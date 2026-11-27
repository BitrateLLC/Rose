use crate::{Endpoint, Error, Result};

pub(crate) fn read_connect_address(input: &[u8], offset: &mut usize) -> Result<Endpoint> {
    let len = read_u8(input, offset)? as usize;
    if len == 0 || *offset + len + 2 > input.len() {
        return Err(Error::InvalidRequest);
    }
    let host = std::str::from_utf8(&input[*offset..*offset + len])
        .map_err(|_| Error::InvalidRequest)?
        .to_owned();
    *offset += len;
    let port = u16::from_be_bytes([input[*offset], input[*offset + 1]]);
    *offset += 2;
    Ok(Endpoint::new(host, port))
}

pub(crate) fn read_u8(input: &[u8], offset: &mut usize) -> Result<u8> {
    if *offset >= input.len() {
        return Err(Error::InvalidRequest);
    }
    let value = input[*offset];
    *offset += 1;
    Ok(value)
}
