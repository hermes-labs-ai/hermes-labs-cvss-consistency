# What changes when a vulnerability rating drops from High to Medium?

**[Rolando Bosch](https://github.com/roli-lpci) · [Hermes Labs](https://hermes-labs.ai) · December 30, 2026**

On Sunday night, December 27, I signed off on a [report](https://github.com/cisagov/vulnrichment/issues/364) that one of our autonomous processes at Hermes Labs had prepared for the U.S. Cybersecurity and Infrastructure Security Agency (CISA). We’d found 36 public records where the severity score for a software vulnerability didn’t match the information used to calculate it.

Monday morning, less than 14 hours later, [CISA wrote back](https://github.com/cisagov/vulnrichment/issues/364#issuecomment-8156055626). They’d gone through the records and recalculated the scores.

We’ve since verified all 36 corrections. In two cases, CISA lowered the score from **8.4 (High) to 6.2 (Medium)**.

Now, what difference does that make to the person who has to fix the software?

## What makes it onto Monday’s list?

Say our engineers have time to get to five fixes this week and we’ve got 50 to go through. Which five do we start with?

To narrow it down before our Monday meeting, I ask an agent to “go through the software we use and bring me everything rated High or Critical.”

Let’s say we use FreeImage, a library for working with images. Both of those corrections were for problems in FreeImage. Each has its own ID. You can look them up under [CVE-2024-28568](https://github.com/cisagov/vulnrichment/blob/25e14fabb0b0d3ebe2ab6b6b1afd7936797952e8/2024/28xxx/CVE-2024-28568.json) and [CVE-2024-28575](https://github.com/cisagov/vulnrichment/blob/25e14fabb0b0d3ebe2ab6b6b1afd7936797952e8/2024/28xxx/CVE-2024-28575.json). The [Common Vulnerabilities and Exposures (CVE) Program](https://www.cve.org/About/Overview) assigns these IDs so the person who found a problem, the developer fixing it and the team using the software can be sure they’re talking about the same thing.

Through its [Vulnrichment project](https://github.com/cisagov/vulnrichment), CISA added a score out of 10 to each record to describe how serious the problem is. The Common Vulnerability Scoring System (CVSS) provides the formula. It takes into account details like how much access someone would need and what could happen to the system. On [the CVSS 3.1 scale](https://www.first.org/cvss/v3.1/specification-document), Medium runs from 4.0 to 6.9. High starts at 7.0.

CISA published both the score and the inputs to that formula. So before the corrections, I could ask the agent two questions about either record.

> **What score did CISA publish?** 8.4. High.
>
> **What score do you get if you calculate it from the information CISA published in that same record?** 6.2. Medium.

**If the agent reads the score, we discuss both issues on Monday. If it calculates the score, neither one makes the list.**

Now imagine I check the agent’s work. It tells me 8.4. I open the record, see 8.4 and think, “Perfect. It got it right.”

And it did. What I’d checked was whether it could read the score. The decision I was about to make depended on whether that score made sense.

## How much time does a team have to fix it?

Take [Atlassian’s published policy](https://www.atlassian.com/trust/security/bug-fix-policy) for its cloud products. After verification, the target for fixing a High severity issue is 28 days. For Medium, it’s 84 days. That’s an eight-week difference.

I’m using their policy to illustrate what a severity rating can mean in practice. We don’t know of any team that changed a deadline because of these two records.

Back at our Monday meeting, if those two issues take up two of our five slots on the strength of that 8.4 alone, which two fixes did we just put off? A discrepancy in the other direction could leave an urgent issue waiting until the next review.

Correcting a score doesn’t fix the underlying software. A [severity score](https://www.first.org/cvss/v3.1/user-guide) tells me only part of what I need to know. Do we use the affected version? Where do we run it? What happens to our customers if it stops working? I’d still want those answers before deciding what we fix first.

## What changed in CVE-2024-50983

Of the 36 corrections, the one I keep coming back to stayed Medium the whole time.

The [original record](https://github.com/cisagov/vulnrichment/blob/25e14fabb0b0d3ebe2ab6b6b1afd7936797952e8/2024/50xxx/CVE-2024-50983.json) said **6.1**. We calculated **5.4**. [CISA published **4.8**](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2024/50xxx/CVE-2024-50983.json).

Where did the third number come from?

One of the questions that goes into the score is how much access someone would already need. The original assessment said someone with basic permissions could take advantage of the vulnerability. CISA’s revised assessment said they’d need much broader privileges. With that change, the calculation gives you 4.8.

Had we instructed our agent to replace 6.1 with 5.4, the record would’ve passed the very check that caught the discrepancy. We’d have left the original assumption about access in place.

**We knew the score and the inputs couldn’t both be right. We still needed CISA to tell us which one to change.**

## Why we checked the published result

In September, [CISA corrected a score](https://github.com/cisagov/vulnrichment/issues/333#issuecomment-5526230961) after [our first review](https://hermes-labs.ai/case-studies/cisa-vulnrichment-score-consistency). That was one record. This time we had 36 more. Before I signed off, our agents had independently repeated the calculations and put together the evidence for each one.

When we went back through the public records Monday night, [we could verify 35 of the 36 updates](https://github.com/cisagov/vulnrichment/issues/364#issuecomment-8173885889). We let CISA know which one still showed the old score.

Tuesday morning, [CISA explained what had happened](https://github.com/cisagov/vulnrichment/issues/364#issuecomment-8186938031). They’d made the correction and missed the last step of publishing it. You can now see the updated score for CVE-2024-53459 in both [the CVE List](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2024/53xxx/CVE-2024-53459.json) and [CISA’s Vulnrichment repository](https://github.com/cisagov/vulnrichment/blob/ce0b139a8189f3983c6c68fa30def80a6bf92a0a/2024/53xxx/CVE-2024-53459.json).

We checked both sources for every record. **All 36 revised scores agree with their inputs.** Thank you to the CISA team for going through these so quickly and for taking the time to follow up on that last one.

## What an agent should do with a conflict

At Hermes Labs, we’re interested in what happens when you give an agent responsibility for a decision. In this case, it could leave two issues off my list without ever giving me a wrong answer. I’d have to know what was missing to even ask about it.

Here’s what I’d want to hear before that Monday meeting.

> I found two records where the published score puts them on your list and the calculation leaves them off. I’ve flagged both for review. Here are the original records and the calculations.

That gives me a chance to make the decision while the publisher checks the records. And when the publisher writes back, I want the agent to check the public copy again. That’s the one it’ll be reading next Monday.

[Check all 36 corrections](corrections.csv) · [Timeline and sources (JSON)](trace.json) · [See the calculations](#check-the-evidence)

## Six publishers and two questions

There’s a question the agent has to answer before it can even start sorting that Monday list by severity. **Does the issue affect the version of the software we use?** If it gets that wrong, an issue could disappear from the list before anyone looks at the score.

On December 30, we sent six other publishers questions about **7,095 distinct CVE records**. Three reports concerned severity scores and three concerned which software versions were affected. All six are pending. We selected these records because we found discrepancies, so the counts can’t tell us how common these problems are across the CVE List.

### Which score did the publisher intend?

The inputs to a CVSS calculation are written in a compact form called a *vector*. In 122 records, we got a different score when we used the published vector and the same version of CVSS. In 39 cases, using that calculation would change the severity rating. The CISA example above is why we asked the publishers to check both values.

| Publisher | Records | Example | Public outcome as of December 30 |
| --- | ---: | --- | --- |
| Patchstack | 85 | [CVE-2023-35877](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2023/35xxx/CVE-2023-35877.json) and [CVE-2022-45804](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2022/45xxx/CVE-2022-45804.json) list different scores for the same vector. | Pending |
| Intel | 12 | In [CVE-2024-40885](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2024/40xxx/CVE-2024-40885.json), the CVSS 4.0 assessment agrees with its inputs while the 3.1 assessment differs. | Pending |
| WatchGuard | 25 | [CVE-2026-138718](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2026/138xxx/CVE-2026-138718.json) and [CVE-2026-138716](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2026/138xxx/CVE-2026-138716.json) share a CVSS 4.0 vector and differ in score. | Pending |

[Vulnogram](https://vulnogram.org/cve-index/cvss#cvss3) had already listed 11 of the Patchstack records and two of the Intel records. [Valitron](https://www.valitron.se/lang/en/news/2026-12-03-watchguard-endpoint-security-cve-2026-138715-kernel-vulnerabilities/), [Rescana](https://www.rescana.com/post/watchguard-fireware-os-2026-4-firebox-cve-2026-93857-october-2026) and [Brandefense](https://brandefense.io/security-news/watchguard-endpoint-security-vulnerabilities-december-2026/) documented related WatchGuard comparisons. We compiled and verified the comparisons we sent.

### Which versions are affected?

Suppose we’re running version 5.1.0. The description says that versions before 5.1.1 are affected. That includes us. But the fields our agent reads say to start at 5.1.1 and stop just before 5.1.1. Read literally, those instructions exclude every version, including ours. [WPScan’s ProfileGrid record](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2022/3xxx/CVE-2022-3578.json) gives an example. We asked how tools should interpret the range and whether an earlier data conversion could explain it.

| Publisher | Records | Question | Public outcome as of December 30 |
| --- | ---: | --- | --- |
| Wordfence | 64 | Which upper limit applies when the description and structured fields differ? | Pending |
| WPScan | 1,268 | Why does the same version appear at both ends of the range? | Pending |
| Chrome | 5,641 | How should consumers interpret [Chrome’s own version fields](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2026/113xxx/CVE-2026-113316.json) when the upper limit repeats as the starting version? | Pending |

Wordfence’s [WP Statistics advisory](https://www.wordfence.com/threat-intel/vulnerabilities/id/d8351204-da6d-443a-98b5-0608bfb1e9d0?source=cve) agrees with the [structured field](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2025/9xxx/CVE-2025-9816.json). Its [Backup Migration advisory](https://www.wordfence.com/threat-intel/vulnerabilities/id/af6a7052-6dab-42f0-a2af-0cf459d309d7?source=cve) agrees with the [written description](https://github.com/CVEProject/cvelistV5/blob/3ac590faf08e3111d12ea161c0459c7fcfd7aec6/cves/2026/7xxx/CVE-2026-7693.json), a difference [Fused](https://www.fused.com/wordpress-vulnerabilities/plugins/backup-backup/cve-2026-7693/) also noted. A rule that always trusts the same field would miss one of the two.

We counted 31 WPScan records with additional ranges separately and excluded them from the total. In 219 Chrome records, CISA supplied a separate, nonempty Google range. The Chrome question concerns Chrome’s fields. [Vulnerix](https://github.com/Avotrix/Vulnerix/pull/30) had already documented a workaround.

## Check the evidence

The [36 before-and-after comparisons](corrections.csv) include the original CVSS 3.1 score, our calculation, CISA’s revised score and the inputs for each. The links point to specific revisions so you can check what readers saw at the time.

### The one record where CISA revised an input

In CVE-2024-50983, the part of the vector that describes the privileges required changed from `PR:L` (Low) to `PR:H` (High).

| CVSS 3.1 assessment | Published score | Score from the vector |
| --- | ---: | ---: |
| Original · Low privileges required | 6.1 | 5.4 |
| Revised · High privileges required | 4.8 | 4.8 |

```text
Before  CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N
After   CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N
```

## What changed in the other 35 CISA records

CISA kept the inputs in these 35 records. The two FreeImage scores moved from High to Medium. The other 33 scores dropped by 0.7 points each and stayed Medium. On a list sorted from highest score to lowest, a 5.9 would now come ahead of all 33. It used to come after them. A team that sorts only by severity would see no change.

| Records | CVSS 3.1 score before | Score after | Unchanged vector |
| ---: | --- | --- | --- |
| 2 | 8.4 High | 6.2 Medium | `CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` |
| 33 | 6.1 Medium | 5.4 Medium | `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N` |

### Verify a correction yourself

1. Choose a row in [corrections.csv](corrections.csv). Open its original Vulnrichment link and find CISA’s `cvssV3_1` entry.
2. Paste the original vector into [FIRST’s calculator](https://www.first.org/cvss/calculator/3.1). Compare the result with the original stored score.
3. Repeat with the revised vector. Check the revised score against both linked public records. For the case where the vector changed, compare `privilegesRequired` too.

The [machine-readable record](trace.json) connects the timeline, publisher questions and source links. [Article metadata](article.jsonld) identifies the author and publisher. The repository’s [offline replay](../../README.md#replay-the-correction) covers the September case.

### Cite this case study

Rolando Bosch, *What changes when a vulnerability rating drops from High to Medium?* Hermes Labs, December 30, 2026. [Case study](https://github.com/hermes-labs-ai/hermes-labs-cvss-consistency/tree/main/reports/2026-12-cisa-cvss) · [Original filing](https://github.com/cisagov/vulnrichment/issues/364) · [CVE List snapshot](https://github.com/CVEProject/cvelistV5/commit/3ac590faf08e3111d12ea161c0459c7fcfd7aec6)

Hermes Labs used AI agents for record comparison, verification and drafting. Rolando Bosch is the responsible human contributor. CISA published the corrections. Credit for the underlying discoveries stays with the original researchers.

CVSS is owned by [FIRST.Org, Inc.](https://www.first.org/cvss/) and used by permission. See the [CVSS 3.1](https://www.first.org/cvss/v3.1/specification-document) and [4.0](https://www.first.org/cvss/v4.0/specification-document) specifications and the [CVE Program Terms of Use](https://www.cve.org/Legal/TermsOfUse).
