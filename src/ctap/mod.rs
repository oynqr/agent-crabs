pub mod cbor;
pub mod credential;
pub mod device;
#[cfg(any(test, feature = "soft-authenticator"))]
pub mod emulator;
pub mod hid;
pub mod hidraw;
pub mod info;
pub mod pin;
pub mod select;
#[cfg(any(test, feature = "soft-authenticator"))]
pub mod soft;

use std::time::Instant;

pub use device::{CtapError, Device, NoObserver};
pub(crate) use device::{Observer, Transport};
pub use info::Info;

pub fn get_info<T: Transport>(
    device: &mut Device<T>,
    deadline: Instant,
) -> Result<Info, CtapError> {
    let response = device
        .cbor(info::COMMAND_GET_INFO, None, deadline, &mut NoObserver)?
        .ok_or(CtapError::Protocol("getInfo returned no data"))?;
    Info::parse(&response)
}

#[cfg(test)]
mod flow_tests;
#[cfg(test)]
mod select_tests;
#[cfg(test)]
mod tests;
