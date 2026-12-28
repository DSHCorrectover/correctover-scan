# Changelog

## [3.8.0] - 2026-12-28

### Added — x402 machine-payable deep audit
- `correctover-scan --deep <url>`: one command from scan to paid deep audit.
  POSTs the target to the pro endpoint; on 402 prints the payment-required
  payload (pay_to / price_usdc / network / next_step) so an x402 agent wallet
  can pay directly and retry with `--x402-pay <b64>` (base64 X-PAYMENT header).
- Endpoint unreachable / non-2xx paths never charge and exit 2 with a clear message.
- Payment is verified server-side; a forged X-PAYMENT is rejected (mutation-tested).

## [3.7.0] - 2026-12-28
- Anonymous run counter (disclosed; opt-out via CORRECTOVER_NO_TELEMETRY).
- Free output slimming; x402 machine-purchase CTA line.
