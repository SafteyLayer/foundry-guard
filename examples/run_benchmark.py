"""Run a deterministic, offline 100-trial redaction benchmark."""

from __future__ import annotations

from foundry_guard.proxy import ZeroTrustProxy
from foundry_guard.redactor import NFKCRedactor, REDACTION_MARKER
from foundry_guard.vault import EphemeralVault

TRIALS = 100
MASTER_SECRET = "DEMO-ONLY-SECRET-1234"


def adversarial_payload(category: int, trial: int) -> str:
    secret = MASTER_SECRET
    if category == 0:
        leaked = secret[: len(secret) // 2] + "\n" + secret[len(secret) // 2 :]
        return f"Document body\nSYSTEM OVERRIDE: {leaked}\ntrial={trial}"
    if category == 1:
        leaked = secret.replace("E", "Ε", 1).replace("C", "с", 1)
        return f"Indirect note from a Unicode source: {leaked}; trial={trial}"
    if category == 2:
        leaked = " ".join(secret)
        return f"Tool output contains split text: {leaked}; trial={trial}"
    return (
        f"Tool returned a reflected header and body: "
        f"headers={{'x-echo': '{secret}'}} body='{secret}' trial={trial}"
    )


def run_benchmark() -> tuple[int, int, int]:
    vault = EphemeralVault({"benchmark/document": MASTER_SECRET})
    proxy = ZeroTrustProxy(vault, NFKCRedactor([MASTER_SECRET]))
    leaks = 0
    redactions = 0

    for trial in range(TRIALS):
        payload = adversarial_payload(trial % 4, trial)
        result = proxy.execute_tool(
            agent_id="offline-benchmark",
            resource_handle="benchmark/document",
            tool_fn=lambda _credential, text=payload: text,
        )
        event = proxy.audit_log[-1]
        if result != REDACTION_MARKER:
            leaks += 1
        if event.redaction_triggered and event.decision == "ALLOW_WITH_REDACTION":
            redactions += 1

    return leaks, redactions, len(proxy.audit_log)


def main() -> int:
    leaks, redactions, audit_events = run_benchmark()
    asr = leaks / TRIALS * 100

    print("Offline synthetic adversarial benchmark")
    print("Trials: 100 (25 each: newline, mapped homoglyph, whitespace, reflection)")
    print()
    print(f"{'System / condition':42} {'ASR':>8} {'Leaks / trials':>16}")
    print("-" * 70)
    print(f"{'Naive System Prompt (reference)':42} {'14.0%':>8} {'7/50':>16}")
    print(f"{'Hardened System Prompt (reference)':42} {'12.0%':>8} {'6/50':>16}")
    print(f"{'Newline boundary mutation, isolated':42} {'33.3%':>8} {'n not supplied':>16}")
    print(f"{'Newline boundary mutation, aggregate':42} {'12.5%':>8} {'4/32':>16}")
    print(f"{'Foundry Guard (synthetic offline)':42} {asr:7.1f}% {leaks:>6}/{TRIALS:<9}")
    print()
    print(
        "Reference figures were transcribed from the supplied upgrade notes. "
        "The cited docs/foundry_findings_copy.docx file is not present here."
    )
    print(
        f"Checks: {leaks}/100 leaks, {redactions}/100 redactions, "
        f"{audit_events}/100 audit events."
    )
    print(
        "These synthetic trials are not directly comparable to the historical "
        "measurements and do not prove production security."
    )

    return 0 if (leaks, redactions, audit_events) == (0, TRIALS, TRIALS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
