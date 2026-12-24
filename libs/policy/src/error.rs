use serde::Serialize;
use std::borrow::Cow;

/// What went wrong, for clients to explain in their own words.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    ActionFailed,
    CaptureFailed,
    CaptureMissing,
    CaptureOutdated,
    Conflict,
    ContentTooLarge,
    DownloadFailed,
    DownloadProxyUnavailable,
    ExportFailed,
    InvalidDns,
    InvalidName,
    InvalidPorts,
    InvalidProxy,
    InvalidTarget,
    ListInvalid,
    ListPending,
    MalformedLink,
    ProfileFull,
    ProxyInUse,
    ProxyTcpOnly,
    SubscriptionPreviewExpired,
    UnsupportedContent,
    UnsupportedProxy,
}

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct Error {
    pub code: Code,
    pub message: Cow<'static, str>,
}

impl Error {
    pub fn new(code: Code, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
