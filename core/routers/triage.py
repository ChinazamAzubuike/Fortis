"""Web endpoints for alert triage. The logic lives in core/triage.py.

Nothing here acts on an account. A person always makes the final decision, and
that decision is saved so it can be reviewed later.

Written with help from Claude (Anthropic).
"""
import logging

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import report_intent as ri
from .. import store
from .. import triage as engine_rules
from engine import chat

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/triage", tags=["triage"])


class AlertRequest(BaseModel):
    alert: str


class DecisionRequest(BaseModel):
    alert: str
    final_verdict: str
    reason: str = ""


def _check_alert(alert: str) -> str:
    alert = store.clean(alert).strip()
    if not alert:
        raise HTTPException(400, "Paste an alert first.")
    if len(alert) > engine_rules.MAX_ALERT_CHARS:
        raise HTTPException(413, "That alert is too long. Paste one alert at a time.")
    return alert


@router.post("")
async def triage_alert(req: AlertRequest):
    """Suggest a verdict. Uses the rules only, so it works without a model."""
    return engine_rules.triage(_check_alert(req.alert))


@router.post("/explain")
async def explain_alert(req: AlertRequest):
    """Ask the AI to explain the verdict in plain English."""
    result = engine_rules.triage(_check_alert(req.alert))
    text = None
    if not ri.is_stub_backend():
        try:
            reply = await chat(engine_rules.explanation_messages(result), max_tokens=250)
            text = engine_rules.check_explanation(reply, result)
        except Exception:
            logger.exception("The AI explanation failed, so using the built-in one")
    if text:
        return {"explanation": text, "written_by": "ai"}
    return {"explanation": engine_rules.plain_explanation(result), "written_by": "rules"}


@router.post("/decision")
async def save_decision(req: DecisionRequest):
    """Save what the analyst decided."""
    alert = _check_alert(req.alert)
    if req.final_verdict not in engine_rules.VERDICTS:
        raise HTTPException(400, "The verdict must be one of: " + ", ".join(engine_rules.VERDICTS))
    # Work out the suggestion again here, instead of trusting what the page sent.
    result = engine_rules.triage(alert)
    changed = req.final_verdict != result["verdict"]
    if changed and not req.reason.strip():
        raise HTTPException(400, "Say why you changed the verdict.")
    saved = store.add_triage_decision(
        alert, result["verdict"], result["priority"],
        [c["name"] for c in result["clues"]], req.final_verdict, req.reason[:1000],
    )
    return {**saved, "suggested_verdict": result["verdict"], "final_verdict": req.final_verdict, "changed": changed}


@router.get("/history")
async def decision_history(limit: int = 20):
    return store.list_triage_decisions(limit)
