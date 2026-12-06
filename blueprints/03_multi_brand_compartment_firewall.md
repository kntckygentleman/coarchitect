# Blueprint 03: Multi-Brand Compartment Firewall

An automated marketing and growth workspace that operates separate business lines cleanly without leaking names, schema claims, or client metrics across brands.

## Why Multi-Brand AI Setups Cross-Contaminate

Teams running two or three distinct businesses (such as B2B software consulting, a creative studio, and an executive personal brand) often share one assistant memory store. Over a multi-step session, the model blends terminology, accidentally references private client domains inside public copy, or launches parallel experimental funnels that split thin traffic too early.

## Plain-English Control Flow

1. Enforce strict entity walls in Python before drafts save. Every campaign payload passes through `audit_brand_compartment_payload` (`engine/reference_gates.py`), checking text against a forbidden-term list mapped per compartment (`enterprise_saas`, `advisory_practice`, `executive_media`). Cross-references fail closed before files hit disk or outbound queues.
2. Validate structured search markup mechanically. Public web pages pass `audit_html_seo_payload`, requiring a real `<script type="application/ld+json">` block that parses cleanly as valid JSON matching an approved schema type (`Organization`, `Product`, `Article`, or `Event`). Broken JSON syntax or mismatched schema tags trigger an immediate rejection.
3. Cap active experiments to preserve clear statistical signal. Each brand compartment permits at most one active campaign (`active_campaigns_in_compartment <= 1`) until conversion attribution stabilizes, preventing scattered micro-tests from starving sample size (`N`).
4. Gate public case studies behind explicit consent and recency tags. Client-facing quotes or conversion percentages fail audit validation unless sample counts, testing windows, and publication permissions are attached explicitly.
5. Keep proprietary internal strategy notes outside customer delivery folders. Inbound third-party analytics drops live strictly in untrusted intake paths (`00_Intake/`), separated from verified outbound client deliverables (`00_Outputs/`).
