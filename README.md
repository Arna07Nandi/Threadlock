# Threadlock v1.5.0 — The 6 MB Agreement Continuity & Contract Drift Shield

![Threadlock Demo](threadlock_demo.gif)

**Threadlock** is a lightweight (~6 MB native Tauri), screen-share-invisible desktop & web guard for independent consultants and small client-service agencies. It catches silent **price, revision, payment-term, usage-rights, and IP drift** between what you agreed on a client call and what arrives in the SOW PDF days later—before you sign.

## Highlights in v1.5.0
- **Soothing Warm-Linen & Sage Glass HUD**: Frameless translucent floating window (`Ctrl+Shift+Space` toggle, `Ctrl+G` Ghost Mode, live Glass opacity slider) that stays hidden on screen shares.
- **Free AI Models + Local-Only BYOK**: Works out of the box with **Threadlock Free Cloud**, or switch in 2 clicks to **Google Gemini Free Tier**, **Groq Free Tier**, **OpenRouter Free Models**, or **100% Offline Local Ollama**. API keys stay strictly on your device.
- **Deterministic Drift Math + AI Polish**: Exact numbers, Net-days, revisions, and IP terms are verified deterministically (zero LLM hallucination), with 1-click **Warm / Firm / Short** push-back replies, **AI Polish**, **Gmail Draft** (zero OAuth required), and **Signed-Ready Drift Memo** export.
- **Whole-Window Drag-and-Drop**: Drop any `.pdf`, `.docx`, `.txt`, or `.md` SOW anywhere on the window (try `samples/Acme_Client_SOW_Draft.pdf`).
- **Bond-Style Morning Queue & Net Payout Math**: Track promises across `Active / Waiting / Done` with clickable client memory pills, plus instant USD/INR/EUR net take-home calculations.

## Quick Start
- **Web App**: [https://threadlock-eight.vercel.app](https://threadlock-eight.vercel.app)
- **Desktop Installers**: Download macOS (`.dmg`) or Windows (`.exe` / `.msi`) from [GitHub Releases](https://github.com/Arna07Nandi/Threadlock/releases).
- **Run Backend Locally**:
  ```bash
  pip install -r requirements.txt
  uvicorn api.server:app --reload
  ```
- **Run Automated Audit Suites**:
  ```bash
  python3 benchmarks/master_production_audit.py
  python3 benchmarks/full_edge_case_suite.py
  python3 benchmarks/security_and_legal_audit.py
  ```

## License
MIT — see [LICENSE](LICENSE).
