use super::*;

pub(super) enum ApiError {
    Kernel(KernelError),
    Dns(DnsError),
    Udp(UdpError),
    Certmesh(CertmeshError),
    Route(RouteError),
    Forbidden(String),
    BadRequest(String),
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
        let (status, message) = match self {
            Self::Kernel(e) => {
                let code = match &e {
                    KernelError::Forbidden(_) | KernelError::Query(QueryError::Forbidden(_)) => {
                        StatusCode::FORBIDDEN
                    }
                    KernelError::Capacity(_) => StatusCode::TOO_MANY_REQUESTS,
                    KernelError::Query(QueryError::Invalid(_)) => StatusCode::BAD_REQUEST,
                    KernelError::Query(QueryError::Eval(_)) | KernelError::Persist(_) => {
                        StatusCode::INTERNAL_SERVER_ERROR
                    }
                };
                (code, e.to_string())
            }
            Self::Dns(e) => {
                let code = match &e {
                    DnsError::InvalidRecord(_) => StatusCode::BAD_REQUEST,
                    DnsError::Io(_) | DnsError::Persist(_) => StatusCode::INTERNAL_SERVER_ERROR,
                };
                (code, e.to_string())
            }
            Self::Udp(e) => {
                let code = match &e {
                    UdpError::InvalidAddr(_) | UdpError::InvalidPayload(_) => {
                        StatusCode::BAD_REQUEST
                    }
                    UdpError::Capacity => StatusCode::TOO_MANY_REQUESTS,
                    UdpError::Closed => StatusCode::SERVICE_UNAVAILABLE,
                    UdpError::NotBound(_) => StatusCode::NOT_FOUND,
                    UdpError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
                };
                (code, e.to_string())
            }
            Self::Certmesh(e) => {
                let code = match &e {
                    CertmeshError::Invalid(_)
                    | CertmeshError::Join(_)
                    | CertmeshError::Words(_)
                    | CertmeshError::Roster(_) => StatusCode::BAD_REQUEST,
                    CertmeshError::NotFounded | CertmeshError::AlreadyInSpace => {
                        StatusCode::CONFLICT
                    }
                    CertmeshError::ApprovalRequired | CertmeshError::NoOperatorKey => {
                        StatusCode::FORBIDDEN
                    }
                    CertmeshError::Crypto(_) | CertmeshError::Persist(_) => {
                        StatusCode::INTERNAL_SERVER_ERROR
                    }
                };
                (code, e.to_string())
            }
            Self::Route(e) => {
                let code = match &e {
                    RouteError::Invalid(_) => StatusCode::BAD_REQUEST,
                    RouteError::Persist(_) => StatusCode::INTERNAL_SERVER_ERROR,
                };
                (code, e.to_string())
            }
            Self::Forbidden(m) => (StatusCode::FORBIDDEN, m),
            Self::Busy(m) => (StatusCode::TOO_MANY_REQUESTS, m),
            Self::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            Self::Unavailable(m) => (StatusCode::SERVICE_UNAVAILABLE, m),
            Self::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, m),
        };
        (status, Json(json!({ "error": message }))).into_response()
    }
}
