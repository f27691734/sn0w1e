import json

from ..models import Event


PRIVATE = {"model_request", "model_response", "tool_result"}


class EventBuffer:
    def __init__(self, state, model):
        self.state, self.model, self.entries = state, model, []
        self.live = None
        self.turn = {}
        self.size, self.truncated = state.trace_bytes, state.trace_truncated

    def observe(self, kind, payload):
        if kind == "model_stream_progress" and self.live:
            self.live(payload)
            return
        if kind == "turn_completed":
            self.turn = payload
            return
        private = kind in PRIVATE
        if private and not self.state.request.policy.trace_enabled:
            return
        payload = self.model.sanitized(payload)
        if private:
            size = len(json.dumps(payload, ensure_ascii=False).encode())
            if self.size + size > self.state.request.policy.trace_byte_limit:
                self.truncated = True
                return
            self.size += size
        self.entries.append((kind, payload, private))

    def flush(self, session):
        for kind, payload, private in self.entries:
            session.add(Event(operation_id=str(self.state.operation_id), session_id=str(self.state.session_id),
                phase=int(self.state.phase), kind=kind, payload=payload, private=private, simulation=self.state.identity.simulation))


def event(session, state, kind, payload=None):
    session.add(Event(operation_id=str(state.operation_id), session_id=str(state.session_id), phase=int(state.phase),
        kind=kind, payload=payload or {}, private=False, simulation=state.identity.simulation))
