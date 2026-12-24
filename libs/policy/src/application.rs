use std::borrow::Cow;

/// Derive the executable name and optional full path for rule preview and capture.
pub fn application(input: &str) -> (&str, Option<&str>) {
    let path = if cfg!(windows) {
        input.rsplit_once(['/', '\\'])
    } else {
        input.rsplit_once('/')
    };
    match path {
        Some((_, name)) => (name, Some(input)),
        None => (input, None),
    }
}

pub(super) fn normalize(value: &str) -> Cow<'_, str> {
    if cfg!(windows) {
        value.replace('\\', "/").to_lowercase().into()
    } else {
        value.into()
    }
}
