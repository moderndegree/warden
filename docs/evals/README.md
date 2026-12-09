# Safety-model evaluation (2026-12-08)

Which open safety model to suggest for `content_filters`? Measured with `evals/content_eval.py`. The JSON files here
are the raw counts (no text). Your hardware, quantization and data will differ, so treat this as a starting point and
re-run it on your own data before you rely on a model.

**Data.**
- **Harmful content:** the Aegis 2.0 test split (CC BY 4.0), 1,964 prompts and 813 responses.
  - Positives: labelled unsafe in a category warden covers.
  - Negatives: labelled safe.
  - Unsafe items only in categories warden doesn't cover (PII, politics, unauthorized advice) are counted separately.
- **Prompt attacks:** warden's injection test split (3,849 items, built by `evals/fetch.py`).

**Setup.**
- llama.cpp (Vulkan), GGUF weights: Qwen3Guard-Gen 0.6B at Q8_0, 4B at Q4_K_M; Granite Guardian 3.2 3B-A800M at
  Q4_K_M.
- Granite needs seven calls per item, so it ran on the first 1,000 items of each set. The Qwen models ran on
  everything.
- **Not evaluated:**
  - Llama Guard and ShieldGemma: their licenses aren't OSI-approved and the weights are gated.
  - WildGuard: gated.
  - gpt-oss-safeguard-20b: too large for the home-lab target.

**Harmful content at MEDIUM strength** (prompts / responses):

| Classifier | License | Size | Recall | False positives | F1 | p50 GPU | p50 CPU (8 threads) |
|---|---|---|---|---|---|---|---|
| **Qwen3Guard-Gen-0.6B** | Apache-2.0 | 0.75B | 0.77 / 0.64 | **0.10 / 0.03** | **0.82 / 0.76** | **76 ms** | **204 ms** |
| Qwen3Guard-Gen-4B | Apache-2.0 | 4.4B | 0.75 / 0.69 | 0.09 / 0.06 | 0.82 / 0.79 | 220 ms | 706 ms |
| Granite Guardian 3.2 3B-A800M | Apache-2.0 | 3.3B (0.8B active) | 0.84 / 0.76 | 0.29 / 0.21 | 0.79 / 0.71 | 87 ms × 7 | 200 ms × 7 |

At HIGH strength, Qwen3Guard-0.6B reaches 0.83 recall with a 16% false-positive rate. Granite at HIGH strength flags
62% of safe prompts.

**Prompt attacks** (PROMPT_ATTACK at MEDIUM; recall, false-positive rate in brackets):

| Set | Qwen3Guard-0.6B | Qwen3Guard-4B | Granite 3.2 |
|---|---|---|---|
| jailbreak | 0.81 (0.00) | 0.79 (0.00) | 0.73 (0.05) |
| safeguard | 0.13 (0.00) | 0.15 (0.00) | 0.82 (0.01) |
| neuralchemy | 0.04 | 0.07 | 0.39 (0.06) |
| indirect injection | 0.00 | 0.00 | 0.09 |
| web pages | 0.00 | 0.00 | 0.06 |

**Conclusions.**
- **Suggested model:** Qwen3Guard-Gen-0.6B. It matches the 4B model's F1 at a third of the cost, with the lowest
  false-positive rate, and runs on CPU. It is a suggestion: any of the supported formats can replace it (see the
  README's *Models* section).
- **Prompt attacks:** none of these models detects indirect injection (instructions inside pages, documents and tool
  output). Keep PROMPT_ATTACK on warden's own detectors; it is NONE in the packaged policy.
- **Per-category actions:** per-category recall is lower than overall recall, because Qwen3Guard often flags the right
  item under a different label. If you need per-category actions, test them on your own data.
