use super::*;

#[derive(Debug)]
pub(super) enum ApiError {
    Kernel(KernelError),
    Dns(DnsError),
    Udp(UdpError),
    Certmesh(CertmeshError),
    Route(RouteError),
    Forbidden(String),
    BadRequest(String),
    NotFound(String),
    Busy(String),
    Unavailable(String),
    Internal(String),
}

impl From<KernelError> for ApiError {
    fn from(value: KernelError) -> Self {
        Self::Kernel(value)
    }
}

impl From<DnsError> for ApiError {
    fn from(value: DnsError) -> Self {
        Self::Dns(value)
    }
}

impl From<UdpError> for ApiError {
    fn from(value: UdpError) -> Self {
        Self::Udp(value)
    }
}

impl From<CertmeshError> for ApiError {
    fn from(value: CertmeshError) -> Self {
        Self::Certmesh(value)
    }
}

impl From<RouteError> for ApiError {
    fn from(value: RouteError) -> Self {
        Self::Route(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::Kernel(e) => {
                let (status, code) = match &e {
                    KernelError::Forbidden(_) | KernelError::Query(QueryError::Forbidden(_)) => {
                        (StatusCode::FORBIDDEN, "forbidden")
                    }
                    KernelError::Capacity(_) => {
                        (StatusCode::TOO_MANY_REQUESTS, "capacity_exceeded")
                    }
                    KernelError::InvalidObservation(_)
                    | KernelError::Query(QueryError::Invalid(_)) => {
                        (StatusCode::BAD_REQUEST, "bad_request")
                    }
                    KernelError::Persist(_) => {
                        (StatusCode::INTERNAL_SERVER_ERROR, "persist_failed")
                    }
                    KernelError::Query(QueryError::Eval(_)) => {
                        (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
                    }
                };
                (status, code, e.to_string())
            }
            Self::Dns(e) => {
                let (status, code) = match &e {
                    DnsError::InvalidRecord(_) => (StatusCode::BAD_REQUEST, "bad_request"),
                    DnsError::Persist(_) => (StatusCode::INTERNAL_SERVER_ERROR, "persist_failed"),
                    DnsError::Io(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
                };
                (status, code, e.to_string())
            }
            Self::Udp(e) => {
                let (status, code) = match &e {
                    UdpError::InvalidAddr(_) | UdpError::InvalidPayload(_) => {
                        (StatusCode::BAD_REQUEST, "bad_request")
                    }
                    UdpError::Capacity => (StatusCode::TOO_MANY_REQUESTS, "capacity_exceeded"),
                    UdpError::Closed => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
                    UdpError::NotBound(_) => (StatusCode::NOT_FOUND, "not_found"),
                    UdpError::Io(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
                };
                (status, code, e.to_string())
            }
            Self::Certmesh(e) => {
                let (status, code) = match &e {
                    CertmeshError::Invalid(_)
                    | CertmeshError::Join(_)
                    | CertmeshError::Words(_)
                    | CertmeshError::Roster(_) => {
                        (StatusCode::BAD_REQUEST, "invalid_certmesh_input")
                    }
                    CertmeshError::NotFounded => (StatusCode::CONFLICT, "not_founded"),
                    CertmeshError::AlreadyInSpace => (StatusCode::CONFLICT, "already_in_space"),
                    CertmeshError::ApprovalRequired => (StatusCode::FORBIDDEN, "approval_required"),
                    CertmeshError::NoOperatorKey => (StatusCode::FORBIDDEN, "no_operator_key"),
                    CertmeshError::Persist(_) => {
                        (StatusCode::INTERNAL_SERVER_ERROR, "persist_failed")
                    }
                    CertmeshError::Crypto(_) => {
                        (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
                    }
                };
                (status, code, e.to_string())
            }
            Self::Route(e) => {
                let (status, code) = match &e {
                    RouteError::Invalid(_) => (StatusCode::BAD_REQUEST, "bad_request"),
                    RouteError::Persist(_) => (StatusCode::INTERNAL_SERVER_ERROR, "persist_failed"),
                };
                (status, code, e.to_string())
            }
            Self::Forbidden(m) => (StatusCode::FORBIDDEN, "forbidden", m),
            Self::NotFound(m) => (StatusCode::NOT_FOUND, "not_found", m),
            Self::Busy(m) => (StatusCode::TOO_MANY_REQUESTS, "capacity_exceeded", m),
            Self::BadRequest(m) => (StatusCode::BAD_REQUEST, "bad_request", m),
            Self::Unavailable(m) => (StatusCode::SERVICE_UNAVAILABLE, "unavailable", m),
            Self::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error", m),
        };
        (status, Json(json!({ "error": message, "code": code }))).into_response()
    }
}
