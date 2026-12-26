from .sqli_common import ResponseSQLiFuzzer


class ParamSQLFuzzer(ResponseSQLiFuzzer):
    """
        Takes the endpoints retrieved by the crawler and fuzzes them for SQLi vulnerabilities
    """
    name: str = "sqli_param"

    def candidates(self, ctx):
        """
            The endpoints with parameters
        """
        endpoints = ctx.get("endpoints") if isinstance(ctx, dict) else getattr(ctx, "endpoints", None)
        for ep in endpoints or []:
            if isinstance(ep, dict):
                yield ep.get("url"), "GET", list(ep.get("params") or []), ep

    def explained(self, signal, body, status_c, meta):
        """
            A page that hardly changed is the same page
        """
        if signal == "error" or status_c != meta.get("base_status"):
            return False
        base_text = meta.get("base_text") or ""
        delta = abs(len(body) - len(base_text))
        return delta < 40 and delta / max(1, len(base_text)) < 0.02
