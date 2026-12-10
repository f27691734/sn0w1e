class V2Error(RuntimeError):
    """Safe, stable error code; never persist an underlying exception's text."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)
