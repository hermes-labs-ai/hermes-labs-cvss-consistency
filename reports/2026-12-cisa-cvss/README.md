# How Hermes Labs verified 36 CVSS corrections in CISA’s public CVE records

**[Rolando Bosch](https://github.com/roli-lpci) · [Hermes Labs](https://hermes-labs.ai) · December 30, 2026**

The most useful correction we got back from CISA was the one that didn’t match our calculation.

The public record said **6.1**. We calculated **5.4**. CISA published **4.8**.

All three numbers belong to the same record. In 35 of the 36 cases we reported, CISA kept the scoring inputs and changed the score. In this one, CISA changed an input too.

[Check all 36 corrections](corrections.csv) · [Timeline and sources (JSON)](trace.json) · [Six reports awaiting outcomes](#six-publishers-and-two-questions)

## What changed in CVE-2024-50983

A CVE record gives people and software a shared reference for a known vulnerability. The U.S. Cybersecurity and Infrastructure Security Agency (CISA) adds information to some of those records through [Vulnrichment](https://github.com/cisagov/vulnrichment). That can include a severity assessment.

In the Common Vulnerability Scoring System (CVSS), a short string called a *vector* captures the inputs. Given the vector and the CVSS version, you can calculate the base score.

For CVE-2024-50983, one input describes the privileges a person would already need. The [original assessment](https://github.com/cisagov/vulnrichment/blob/25e14fabb0b0d3ebe2ab6b6b1afd7936797952e8/2024/50xxx/CVE-2024-50983.json) said Low (`PR:L`). The [revised assessment](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2024/50xxx/CVE-2024-50983.json) says High (`PR:H`). Requiring more privileges lowers the score here. That’s how we got from 5.4 to 4.8.

| CVSS 3.1 assessment | Published score | Score from the vector |
| --- | ---: | ---: |
| Original · Low privileges required | 6.1 | 5.4 |
| Revised · High privileges required | 4.8 | 4.8 |

```text
Before  CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N
After   CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N
```

Imagine we had programmed an agent to fix every mismatch by replacing the stored score with its own calculation. It would have written 5.4. Run the check again and it would pass. We would have preserved the very input CISA chose to change.

**A consistency check can tell you that two fields disagree. Deciding which one to change is a different question.**

## What changed in the other 35 CISA records

In September, [CISA republished one score](https://github.com/cisagov/vulnrichment/issues/333#issuecomment-5526230961) after an earlier Hermes Labs review. That [first case](https://hermes-labs.ai/case-studies/cisa-vulnrichment-score-consistency) is separate from the December count. In December, Hermes Labs agents checked scores against their inputs and independently repeated the calculations. I reviewed the work and approved [the report covering 36 records](https://github.com/cisagov/vulnrichment/issues/364).

Two scores moved from High to Medium. The other 33 stayed Medium. A check that compared only severity labels would have missed those 33 and the changed input above.

| Records | CVSS 3.1 score before | Score after | Unchanged vector |
| ---: | --- | --- | --- |
| 2 | 8.4 High | 6.2 Medium | `CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` |
| 33 | 6.1 Medium | 5.4 Medium | `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N` |

Suppose a team reviews High and Critical items the same day. Reading the original score in [CVE-2024-28568](https://github.com/cisagov/vulnrichment/blob/25e14fabb0b0d3ebe2ab6b6b1afd7936797952e8/2024/28xxx/CVE-2024-28568.json) would put it on today’s list. Calculating the score from the same record would leave it out. Both readers could retrieve the right document and still make different decisions.

## Why we checked the published result

On December 28, CISA [confirmed it had recalculated and republished the scores](https://github.com/cisagov/vulnrichment/issues/364#issuecomment-8156055626). When we checked, [35 updates were visible](https://github.com/cisagov/vulnrichment/issues/364#issuecomment-8173885889). One still showed the old value.

The next day, CISA [confirmed it had made the last change and missed the publication step](https://github.com/cisagov/vulnrichment/issues/364#issuecomment-8186938031). That record, CVE-2024-53459, now shows the correction in both [the CVE List](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2024/53xxx/CVE-2024-53459.json) and [Vulnrichment](https://github.com/cisagov/vulnrichment/blob/ce0b139a8189f3983c6c68fa30def80a6bf92a0a/2024/53xxx/CVE-2024-53459.json).

That last step matters when you give an agent responsibility for following up. A reply can close the conversation while the next person who downloads the record still gets the old answer.

We checked each ID against the original Vulnrichment record and both revised public copies. **All 36 revised scores agree with their vectors.** The [evidence table](corrections.csv) links to all three snapshots for each ID.

## Six publishers and two questions

On December 30, Hermes Labs sent six separate reports covering **7,095 distinct CVE records**. These are open questions about records selected for apparent discrepancies. They give us no estimate of the error rate across the CVE List.

### Which score did the publisher intend?

In 122 records, the base score differed from the result of calculating the published vector under the same CVSS version. Keeping the vectors fixed would change the severity band in 39 cases. The CISA example above is why we asked the publishers to check both values.

| Publisher | Records | Example | Public outcome as of December 30 |
| --- | ---: | --- | --- |
| Patchstack | 85 | [CVE-2023-35877](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2023/35xxx/CVE-2023-35877.json) and [CVE-2022-45804](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2022/45xxx/CVE-2022-45804.json) list different scores for the same vector. | Pending |
| Intel | 12 | In [CVE-2024-40885](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2024/40xxx/CVE-2024-40885.json), the CVSS 4.0 assessment agrees with its inputs while the 3.1 assessment differs. | Pending |
| WatchGuard | 25 | [CVE-2026-138718](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2026/138xxx/CVE-2026-138718.json) and [CVE-2026-138716](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2026/138xxx/CVE-2026-138716.json) share a CVSS 4.0 vector and differ in score. | Pending |

[Vulnogram](https://vulnogram.org/cve-index/cvss#cvss3) had already listed 11 of the Patchstack records and two of the Intel records. [Valitron](https://www.valitron.se/lang/en/news/2026-12-03-watchguard-endpoint-security-cve-2026-138715-kernel-vulnerabilities/), [Rescana](https://www.rescana.com/post/watchguard-fireware-os-2026-4-firebox-cve-2026-93857-october-2026) and [Brandefense](https://brandefense.io/security-news/watchguard-endpoint-security-vulnerabilities-december-2026/) documented related WatchGuard comparisons. We compiled and verified the comparisons we sent.

### Which versions are affected?

Suppose a record says that versions before 5.1.1 are affected. Its structured fields say to start at 5.1.1 and stop just before 5.1.1. Read literally, no version qualifies. [WPScan’s ProfileGrid record](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2022/3xxx/CVE-2022-3578.json) gives an example. We asked how tools should interpret the range and whether an earlier data conversion could explain it.

| Publisher | Records | Question | Public outcome as of December 30 |
| --- | ---: | --- | --- |
| Wordfence | 64 | Which upper limit applies when the description and structured fields differ? | Pending |
| WPScan | 1,268 | Why does the same version appear at both ends of the range? | Pending |
| Chrome | 5,641 | How should consumers interpret [Chrome’s own version fields](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2026/113xxx/CVE-2026-113316.json) when the upper limit repeats as the starting version? | Pending |

Wordfence’s [WP Statistics advisory](https://www.wordfence.com/threat-intel/vulnerabilities/id/d8351204-da6d-443a-98b5-0608bfb1e9d0?source=cve) agrees with the [structured field](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2025/9xxx/CVE-2025-9816.json). Its [Backup Migration advisory](https://www.wordfence.com/threat-intel/vulnerabilities/id/af6a7052-6dab-42f0-a2af-0cf459d309d7?source=cve) agrees with the [written description](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2026/7xxx/CVE-2026-7693.json), a difference [Fused](https://www.fused.com/wordpress-vulnerabilities/plugins/backup-backup/cve-2026-7693/) also noted. A rule that always trusts the same field would miss one of the two.

We counted 31 WPScan records with additional ranges separately and excluded them from the total. In 219 Chrome records, CISA supplied a separate, nonempty Google range. The Chrome question concerns Chrome’s fields. [Vulnerix](https://github.com/Avotrix/Vulnerix/pull/30) had already documented a workaround.

## What an agent should do with a conflict

If you’re building a system that acts on these records, keep the published value, the calculated value and the source revision together. Flag the decision that would change. Ask the publisher which input they intended. Then read back the version your system will actually use.

That last read caught the 36th record. Keeping both versions let us explain the one that came back at 4.8.

## Check the evidence

1. Choose a row in [corrections.csv](corrections.csv). Open its original Vulnrichment link and find CISA’s `cvssV3_1` entry.
2. Paste the original vector into [FIRST’s calculator](https://www.first.org/cvss/calculator/3.1). Compare the result with the original stored score.
3. Repeat with the revised vector. Check the revised score against both linked public records. For the case where the vector changed, compare `privilegesRequired` too.

The [machine-readable record](trace.json) connects the timeline, publisher questions and source links. [Article metadata](article.jsonld) identifies the author and publisher. The repository’s [offline replay](../../README.md#replay-the-correction) covers the September case.

### Cite this case study

Rolando Bosch, *How Hermes Labs verified 36 CVSS corrections in CISA’s public CVE records*, Hermes Labs, December 30, 2026. [Case study](https://github.com/hermes-labs-ai/hermes-labs-cvss-consistency/tree/main/reports/2026-12-cisa-cvss) · [Original filing](https://github.com/cisagov/vulnrichment/issues/364) · [CVE List snapshot](https://github.com/CVEProject/cvelistV5/commit/3ac590faf08e3111d12ea161c0459c7fcfd7aec6)

Hermes Labs used AI agents for record comparison, verification and drafting. Rolando Bosch is the responsible human contributor. CISA published the corrections. Credit for the underlying discoveries stays with the original researchers.

CVSS is owned by [FIRST.Org, Inc.](https://www.first.org/cvss/) and used by permission. See the [CVSS 3.1](https://www.first.org/cvss/v3.1/specification-document) and [4.0](https://www.first.org/cvss/v4.0/specification-document) specifications and the [CVE Program Terms of Use](https://www.cve.org/Legal/TermsOfUse).
