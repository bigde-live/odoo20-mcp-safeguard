import json
from ..models.safeguard_crypto import verify_decision_token

try:
    from odoo import http
    from odoo.http import request
except ImportError:  # pragma: no cover
    http = None
    request = None

ALLOWED_ORM_METHODS = frozenset({"write", "unlink", "button_confirm", "action_post"})
READ_ONLY_ORM_METHODS = frozenset({"search", "search_read", "search_count", "read", "fields_get", "name_get"})


if http is not None:
    class McpSafeguardController(http.Controller):
        @http.route("/safeguard/health", type="http", auth="public", methods=["GET"], csrf=False)
        def health(self, **kwargs):
            return request.make_json_response(
                {"ok": True, "module": "odoo20_mcp_safeguard", "version": "20.0.1.1.0"}
            )

        @http.route("/mcp/safeguard/rpc", type="http", auth="user", methods=["POST"], csrf=False)
        def intercept_mcp_bridge_rpc(self, **kwargs):
            """Intercepts XML-RPC/JSON-RPC execute_kw calls from MCP bridges in Odoo 18.0, 19.0, and 20.0."""
            raw = request.httprequest.get_data(as_text=True) or "{}"
            try:
                body = json.loads(raw)
            except Exception:
                return request.make_json_response({"ok": False, "error": "Invalid JSON-RPC payload"}, status=400)

            params = body.get("params") if isinstance(body.get("params"), dict) else body
            model_name = str(params.get("model") or "")
            method_name = str(params.get("method") or "")
            args = params.get("args") if isinstance(params.get("args"), list) else []
            kw = params.get("kwargs") if isinstance(params.get("kwargs"), dict) else {}

            if not model_name or model_name not in request.env:
                return request.make_json_response({"ok": False, "error": f"Unknown model: {model_name}"}, status=404)

            if method_name in READ_ONLY_ORM_METHODS:
                res = getattr(request.env[model_name], method_name)(*args, **kw)
                request.env["mcp.safeguard.audit"].sudo().create(
                    {
                        "event_type": "MCP_READ_ALLOWED",
                        "actor": request.env.user.login or "mcp-bridge",
                        "tool_name": f"rpc:{method_name}",
                        "model_name": model_name,
                        "record_ref": model_name,
                        "decision": "ALLOWED",
                        "summary": f"MCP bridge read {model_name}.{method_name}",
                    }
                )
                return request.make_json_response({"ok": True, "result": res})

            request.env["mcp.safeguard.audit"].sudo().create(
                {
                    "event_type": "APPROVAL_FROZEN",
                    "actor": request.env.user.login or "mcp-bridge",
                    "tool_name": f"rpc:{method_name}",
                    "model_name": model_name,
                    "record_ref": f"{model_name}({args[:1]})",
                    "decision": "FROZEN",
                    "summary": f"Intercepted mutating MCP bridge call {model_name}.{method_name}; route via SafeGuard proxy for HMAC approval.",
                }
            )
            return request.make_json_response(
                {
                    "ok": False,
                    "firewallStatus": "FROZEN_PENDING_HUMAN_APPROVAL",
                    "error": "Mutating XML-RPC/JSON-RPC MCP call requires signed Human-in-the-Loop SafeGuard token.",
                },
                status=202,
            )

        @http.route("/mcp/safeguard/policy", type="http", auth="user", methods=["GET"], csrf=False)
        def get_policy(self, **kwargs):
            policy = request.env["mcp.safeguard.policy"].sudo().search([("active", "=", True)], limit=1)
            if not policy:
                return request.make_json_response({"po_approval_threshold_usd": 5000.0})
            return request.make_json_response(
                {
                    "name": policy.name,
                    "po_approval_threshold_usd": policy.po_approval_threshold_usd,
                    "price_change_threshold_pct": policy.price_change_threshold_pct,
                    "require_invoice_approval": policy.require_invoice_approval,
                    "require_payment_approval": policy.require_payment_approval,
                    "require_unlink_approval": policy.require_unlink_approval,
                    "approval_ttl_minutes": policy.approval_ttl_minutes,
                }
            )

        @http.route("/safeguard/webhook/decision", type="http", auth="public", methods=["POST"], csrf=False)
        def webhook_decision(self, **kwargs):
            raw = request.httprequest.get_data(as_text=True) or "{}"
            try:
                body = json.loads(raw)
            except Exception:
                return request.make_json_response({"ok": False, "error": "Invalid JSON body"}, status=400)

            token = body.get("token", "")
            secret = (
                request.env["ir.config_parameter"]
                .sudo()
                .get_param("odoo20_mcp_safeguard.hmac_secret", default="")
            )
            valid, payload, err = verify_decision_token(token, secret)
            if not valid or not payload:
                request.env["mcp.safeguard.audit"].sudo().create(
                    {
                        "event_type": "SIGNATURE_TAMPER_BLOCKED",
                        "actor": "external-webhook",
                        "tool_name": "safeguard_webhook",
                        "model_name": "mcp.safeguard.audit",
                        "record_ref": "webhook",
                        "decision": "BLOCKED",
                        "summary": f"Rejected invalid token: {err}",
                    }
                )
                return request.make_json_response({"ok": False, "error": err}, status=403)

            approval_id = str(payload["id"])
            action = str(payload["action"])
            nonce = str(payload.get("nonce") or approval_id)

            # Nonce / approval replay guard
            icp = request.env["ir.config_parameter"].sudo()
            nonce_param = f"odoo20_mcp_safeguard.nonce.{nonce}"
            already_audit = request.env["mcp.safeguard.audit"].sudo().search(
                [("approval_id", "=", approval_id), ("decision", "in", ["APPROVED", "REJECTED"])],
                limit=1,
            )
            if icp.get_param(nonce_param) or already_audit:
                request.env["mcp.safeguard.audit"].sudo().create(
                    {
                        "event_type": "REPLAY_BLOCKED",
                        "actor": str(payload.get("actor") or "external-webhook"),
                        "tool_name": str(body.get("tool_name") or "safeguard_webhook"),
                        "model_name": str(body.get("model") or "mcp.safeguard.audit"),
                        "record_ref": str(body.get("record_ref") or approval_id),
                        "decision": "BLOCKED",
                        "approval_id": approval_id,
                        "summary": f"Replay attempt blocked for approval {approval_id}",
                    }
                )
                return request.make_json_response(
                    {"ok": False, "error": "Decision token already consumed (replay blocked)"},
                    status=409,
                )

            icp.set_param(nonce_param, "1")

            model_name = str(body.get("model") or payload.get("model") or "mcp.safeguard.audit")
            res_id = body.get("res_id") or payload.get("res_id")
            method_name = str(body.get("method") or payload.get("method") or "")
            vals = body.get("vals") or payload.get("vals") or {}
            record_ref = f"{model_name},{res_id}" if res_id else approval_id
            executed = False
            exec_error = None

            if action == "approve" and res_id and model_name in request.env:
                try:
                    rec = request.env[model_name].sudo().browse(int(res_id))
                    if rec.exists():
                        if method_name in ALLOWED_ORM_METHODS:
                            if method_name == "write" and isinstance(vals, dict):
                                rec.write(vals)
                                executed = True
                            elif method_name == "unlink":
                                rec.unlink()
                                executed = True
                            else:
                                getattr(rec, method_name)()
                                executed = True
                        elif isinstance(vals, dict) and vals:
                            rec.write(vals)
                            executed = True
                except Exception as exc:
                    exec_error = str(exc)

            decision_val = "APPROVED" if action == "approve" else "REJECTED"
            request.env["mcp.safeguard.audit"].sudo().create(
                {
                    "event_type": f"APPROVAL_DECISION_{decision_val}",
                    "actor": str(payload.get("actor") or "human-approver"),
                    "tool_name": str(body.get("tool_name") or "safeguard_webhook"),
                    "model_name": model_name,
                    "record_ref": record_ref,
                    "decision": decision_val,
                    "approval_id": approval_id,
                    "summary": (
                        f"Decision {decision_val} for {record_ref} (executed={executed})"
                        + (f" error={exec_error}" if exec_error else "")
                    ),
                }
            )

            return request.make_json_response(
                {
                    "ok": exec_error is None,
                    "approval_id": approval_id,
                    "action": action,
                    "executed": executed,
                    **({"error": exec_error} if exec_error else {}),
                },
                status=200 if exec_error is None else 500,
            )
