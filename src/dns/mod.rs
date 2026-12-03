mod build;
mod full_message;
mod header;
mod name;
mod question;
mod resource_record;
#[cfg(test)]
mod test_support;

pub use build::build_query;
pub use full_message::{DnsMessage, parse_message};
pub use header::DnsHeader;
pub use name::read_name;
pub use question::QuestionFormat;
pub use resource_record::RecordFormat;
