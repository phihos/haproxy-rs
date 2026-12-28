//! What a connection does with what it receives, told as it happens to whoever
//! asks: the traces of the runtime. Nobody asking costs one load.
//! C: the TRACE() calls of h3.c

use std::rc::Rc;

use super::Stream;

/// Told each step, with the stream it is about.
pub type Watch = Rc<dyn Fn(Step<'_>, &Stream)>;

/// A function of C's which begins and ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Function {
    UniInit,
    Receive,
    RequestHead,
    ResponseHead,
    Trailers,
    Data,
    BodySize,
    Settings,
    Goaway,
    Push,
}

/// Something noteworthy on the way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Point {
    /// A CANCEL_PUSH or MAX_PUSH_ID without its identifier.
    PushTruncated,
    /// ... or with more than it.
    PushMismatch,
    /// A QPACK stream of the peer says what it may not.
    NonH3Uni,
    /// The stream ended, without data, inside a frame.
    TruncatedAtEnd,
    /// A request with neither `:authority` nor `Host`.
    AuthorityMissing,
    /// A status of three bytes which are not digits.
    StatusDigits,
    TrailersQpack,
    UniTypeIncomplete,
    ControlDuplicated,
    PushFromClient,
    PushFromServer,
    DecoderDuplicated,
    EncoderDuplicated,
    UniTypeUnknown,
    UniUnreadable,
    ContentLength,
    AuthorityDiffers,
    AuthorityEmpty,
    PseudoControl,
    PseudoLate,
    FieldName,
    Underscore,
    ValueControl,
    EmptyHeaders,
    Qpack,
    MethodDuplicated,
    MethodInvalid,
    PathDuplicated,
    PathForbidden,
    SchemeDuplicated,
    SchemeInvalid,
    AuthorityDuplicated,
    PseudoUnknown,
    PseudoMissing,
    PathInvalid,
    AuthorityInvalid,
    UriInvalid,
    AdvancedMethod,
    UnexpectedPayload,
    ContentLengthInvalid,
    ConnectionHeader,
    TeHeader,
    StatusDuplicated,
    StatusInvalid,
    InterimEnds,
    StatusOutOfRange,
    ResponsePayload,
    InterimResponse,
    FinalResponse,
    EmptyTrailers,
    EmptyEom,
    TrailersPseudo,
    TrailersName,
    TrailersForbidden,
    TrailersValue,
    TrailersNoRoom,
    NoData,
    GoawayTruncated,
    GoawayLength,
    ControlClosed,
    FinWithoutData,
    TruncatedOnFin,
    NoMessage,
    TruncatedHeader,
    IncompleteHeader,
    NewFrame,
    InvalidFrame,
    FrameTooBig,
    IncompletePayload,
    CancelPush,
    GoawayError,
    SettingsError,
    PushPromiseTruncated,
    PushPromise,
    UnknownEnds,
}

/// One step.
#[derive(Debug, Clone, Copy)]
pub enum Step<'a> {
    Enter(Function),
    Leave(Function),
    /// The function is left because of an error.
    Failed(Function),
    At(Point),
    /// A field of a head, as it was decoded.
    Field(&'a [u8], &'a [u8]),
}
