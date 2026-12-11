"""
How to test an agent that calls the model — without a model.

Subclass the agent and override `_json` to return a scripted reply. The logic
under test is your real code; only the model is replaced, because it is the one
part that cannot be relied on. Team 1 tests every rule this way, and runs the
real model separately to measure behaviour (see README §6).
"""

from app.agents.base_agent import BaseAgent


class WordingAgent(BaseAgent):
    """A stand-in for an agent step that asks the model for wording."""

    name = "requirement_agent"
    artefact_type = "requirement"
    prompt_template_version = "example-v1"

    def word(self, threat_id: str) -> str:
        reply = self._json(f"Write one requirement mitigating {threat_id}.", purpose="derive")
        text = str(reply.get("requirement", "")).strip()
        # A rule enforced in code, not asked of the model:
        if "shall" not in text:
            raise ValueError("a requirement must be a testable 'shall' statement")
        return text


def scripted(reply: dict) -> WordingAgent:
    class Scripted(WordingAgent):
        def _json(self, *args, **kwargs):
            return reply

    agent = Scripted()
    agent.reset_calls()
    return agent


def test_rule_accepts_a_shall_statement():
    agent = scripted({"requirement": "Unlock commands shall be authenticated."})
    assert agent.word("T1") == "Unlock commands shall be authenticated."


def test_rule_rejects_vague_wording():
    agent = scripted({"requirement": "Make the lock secure."})
    try:
        agent.word("T1")
    except ValueError:
        return
    raise AssertionError("vague wording must be rejected in code")
