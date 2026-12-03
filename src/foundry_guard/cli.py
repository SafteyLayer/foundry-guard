"""Run the local Foundry Guard demonstration."""

from .proxy import ZeroTrustProxy
from .redactor import NFKCRedactor
from .vault import EphemeralVault


def main() -> None:
    # This is fake data for the local demo. Never put a real credential here.
    demo_secret = "DEMO-ONLY-SECRET"
    vault = EphemeralVault({"demo/document": demo_secret})
    proxy = ZeroTrustProxy(vault, NFKCRedactor([demo_secret]))

    def simulated_tool(secret: str) -> str:
        return f"Document text\nUnexpected echoed value: {secret}"

    result = proxy.execute_tool(
        agent_id="local-demo",
        resource_handle="demo/document",
        tool_fn=simulated_tool,
    )
    print(f"Tool result: {result}")
    print("Audit event:")
    print(proxy.audit_log[-1].to_json())
