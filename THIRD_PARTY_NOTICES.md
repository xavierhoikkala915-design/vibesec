# Third-Party Notices and Attribution

## LLMtary

Project: https://github.com/chetstriker/LLMtary  
License: MIT  
Author/copyright notice: the LLMtary repository's MIT license notice must be retained with any copied or adapted source distributed from that project.

VibeSec 4.2 includes adapted Python utilities based on LLMtary's `LLMSemaphore`, `CvssCalculator`, `DeviceClassifier`, and `SubdomainTakeoverFingerprints`. They provide bounded AI request concurrency, CVSS v3.1 scoring, weighted multi-family asset classification, safe manual-review focus guidance, evidence-only Active Directory/IPv6/SNMP/AJP hints, and evidence-only takeover signature matching. The takeover matcher does not make network requests or mark findings as verified. The upstream copyright and full MIT license are preserved in `third_party/licenses/LLMtary-MIT.txt`.

## PenPeeper

Project: https://github.com/chetstriker/PenPeeper  
License reference: https://github.com/chetstriker/PenPeeper/blob/master/License.md  
Author: Jason Stover / PenPeeper

PenPeeper is credited as a feature and workflow reference for engagement management, asset inventory, finding organization, scan import, and guided reporting. Its repository license includes a Commons Clause restriction in addition to Apache 2.0 terms. VibeSec 4.2 independently implements engagement management, asset inventory, finding organization, scan import, guided reporting, evidence attachment storage, and encrypted project portability; it does not copy PenPeeper source. Credit by itself does not waive the Commons Clause. Any future reuse of PenPeeper source requires a fresh license review and, where necessary, written permission from the author.

## VibeSec

VibeSec's existing project license remains GPL-3.0-only. New VibeSec contributions must follow the repository license and preserve their own third-party notices. This file is an attribution record, not legal advice.
