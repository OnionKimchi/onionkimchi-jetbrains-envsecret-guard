# EnvSecret Guard (JetBrains Marketplace) — Launch, Build & Licensing Guide

**Architecture**: 100% Local IDE Execution (IntelliJ Platform JVM).  
**External Infrastructure Cost**: **$0/month** (Zero servers, Zero cloud databases, Zero telemetry/data egress).

---

## 1. Local Build, Test & Verification Commands

Run on your build machine or CI (GitHub Actions Ubuntu runner recommended to avoid bloating local Windows C: cache):

```bash
# 1. Run Kotlin unit tests (SecretScanner, EnvDiffEngine, CheckLicense)
./gradlew test

# 2. Build distributable plugin ZIP (build/distributions/envsecret-guard-1.0.0.zip)
./gradlew buildPlugin

# 3. Verify compatibility against recommended IntelliJ Platform IDEs (IDEA, WebStorm, PyCharm, etc.)
./gradlew verifyPlugin

# 4. (Optional) Launch sandboxed IDE locally for manual QA
./gradlew runIde

# 5. Sign & publish to JetBrains Marketplace (requires env vars: CERTIFICATE_CHAIN, PRIVATE_KEY, PUBLISH_TOKEN)
./gradlew signPlugin publishPlugin
```

> **IDE Compatibility**: Because `plugin.xml` depends only on `com.intellij.modules.platform`, this single binary automatically runs on **IntelliJ IDEA (Community & Ultimate), WebStorm, PyCharm, GoLand, Rider, PhpStorm, RubyMine, CLion, and DataGrip**!

---

## 2. JetBrains Marketplace Paid/Freemium Licensing Setup

### `<product-descriptor>` Configuration (`plugin.xml` & `build.gradle.kts`)
- `code="PONIONENVG"` — Replace with the exact Product Code assigned by JetBrains Marketplace once your Paid Plugin application is approved.
- `release-date="20261229"` — Major release date (`YYYYMMDD`).
- `release-version="10000"` — Marketplace integer major version (`1.0` -> `10000`).
- `optional="true"` — Enables **Freemium** mode: users can install and use Free features (Inline Secret Leak Highlighting + Single `.env` Diff) indefinitely, while Pro features (Full Project Batch Scan, Multi-Env Drift Matrix, Custom Allowlists, One-Click Sanitized `.env.example` Export) unlock automatically via JetBrains' native 30-day Free Trial or Paid License checked in `CheckLicense.kt`.

### Recommended Pricing (Individual + Organization Commercial Tiers)
| Plan | Billing | Suggested Price | Target Buyer |
| :--- | :--- | :--- | :--- |
| **Free** | Forever | $0 | Individual devs testing inline leak guard & single `.env` diff |
| **Pro (Individual)** | Monthly / Annual | **$2.90/mo** or **$29/yr** | Freelancers & individual engineers |
| **Pro (Organization)** | Monthly / Annual | **$5.90/mo** or **$59/yr** per seat | Engineering teams & security-conscious companies |

---

## 3. Vendor Setup, Commission & Korea Payout Notes

1. **Vendor Registration**:
   - Sign in to [JetBrains Marketplace](https://plugins.jetbrains.com/) -> **Upload Plugin** -> Create Organization **`OnionKimchi Labs`**.
   - Request **Paid Plugin Vendor** status & sign the JetBrains Marketplace Developer Agreement.
2. **Commission & Tax Handling**:
   - JetBrains Marketplace charges a **15% commission** on direct Marketplace sales (**85% net payout to vendor**; note that reseller/partner-assisted enterprise sales may carry a different schedule per the Developer Agreement).
   - JetBrains acts as Merchant of Record: handles global billing, invoicing, local VAT/sales tax collection, and license key generation/revocation.
3. **South Korea International Wire Payout Notes**:
   - **Payout Method**: International Bank Wire (SWIFT/BIC) via JetBrains self-billing invoices.
   - **Minimum Payout Threshold**: **$200 / €200** (balances below the threshold are automatically cleared out once a year on **December 31**).
   - **Bank Fees**: JetBrains pays outgoing wire fees; Korean recipient/intermediary bank fees (~₩10,000–₩20,000) are deducted by the receiving Korean bank (USD 외화통장 recommended to avoid forced FX conversion spread).
   - **Required Details**: Exact English account holder name, Korean bank SWIFT/BIC code, account number, and English residential/business address matching bank records.

---

## 4. JetBrains Marketplace SEO Listing Copy

- **Plugin Name**: `EnvSecret Guard — Local Secret Leak Scanner & .env Diff`
- **Short Summary (1-liner)**: `Catch hardcoded API keys (AWS, OpenAI, Anthropic, GitHub, Stripe) and .env drift locally inside your IDE — 100% offline, zero servers.`
- **Feature Highlights**:
  - **100% Air-Gapped Local Execution**: Unlike cloud scanners, EnvSecret Guard never transmits source code or `.env` files to external servers. Easy InfoSec sign-off.
  - **Real-Time Secret Leak Guard**: Instant inline highlights for AWS keys, OpenAI/Anthropic LLM keys, GitHub PATs, Stripe live keys, Slack tokens, PEM private keys, and high-entropy assignments with smart placeholder filtering.
  - **`.env` Drift Diff & Safe `.env.example` Generator**: Spot missing keys, extra keys, empty values, and accidental live secrets committed into `.env.example` before pushing to Git.
  - **Works Across All JetBrains IDEs**: One lightweight plugin for IntelliJ IDEA, WebStorm, PyCharm, GoLand, Rider, PhpStorm, and DataGrip.
- **Target Tags**: `security`, `env`, `dotenv`, `secret-scanner`, `devsecops`, `git`, `diff`, `api-keys`, `compliance`.
