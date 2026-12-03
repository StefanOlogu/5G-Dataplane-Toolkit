use crate::wire::BoxError;

//helper for reading QNAME and NAME
pub fn read_name(msg: &[u8], offset: usize) -> Result<(Vec<u8>, usize), BoxError> {
    let mut name = vec![];
    let mut current_pos = offset;
    let mut resume: Option<usize> = None;
    let mut ptr_barrier = usize::MAX;

    loop {
        let b = *msg
            .get(current_pos)
            .ok_or("name runs past end of message")?;
        if b == 0x00 {
            break;
        }
        if b & 0xC0 == 0xC0 {
            if current_pos >= ptr_barrier {
                return Err("pointer cycle detected".into());
            } else {
                ptr_barrier = current_pos;
            }

            if resume.is_none() {
                resume = Some(current_pos + 2);
            }

            let b2 = *msg.get(current_pos + 1).ok_or("pointer truncated")? as u16;
            current_pos = (((b as u16) << 8 | b2) & 0x3FFF) as usize;
        } else {
            let length = b as usize;
            let start = current_pos + 1;
            let end = start + length;
            let label = msg
                .get(start..end)
                .ok_or("label runs past end of message")?;

            if !name.is_empty() {
                name.push(b'.');
            }

            name.extend_from_slice(label);
            current_pos = end;
        }
    }

    Ok((name, resume.unwrap_or(current_pos + 1)))
}
