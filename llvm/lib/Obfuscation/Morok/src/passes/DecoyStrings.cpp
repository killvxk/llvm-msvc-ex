// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/DecoyStrings.cpp
//
// Sprinkle decoy logging calls across the module.  Each call looks like a
// legitimate diagnostics/instrumentation function writing a log line — firmware
// init output, hardware calibration data, build metadata, distribution notices.
// A reverse engineer tracing the call graph finds plausible-looking logging
// infrastructure and wastes time cross-referencing document numbers that don't
// exist.

#include "morok/passes/DecoyStrings.hpp"

#include "morok/ir/InstUtil.hpp"
#include "morok/ir/PolyPrimitives.hpp"

#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/NoFolder.h"
#include "llvm/IR/Type.h"
#include "llvm/Support/ModRef.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

using namespace llvm;

namespace morok::passes {

namespace {

constexpr std::size_t kNumDecoys = 30;

// Procedural multi-domain decoy templates.  Placeholders are filled per build
// from `IRRandom` so identifiers, program families, sites, and review metadata
// vary across binaries.  Nuclear-themed entries are fictional administrative,
// archival, and assessment logs: they use public vocabulary but contain no
// operational designs, routes, credentials, or facility-specific data.
constexpr std::array<std::string_view, kNumDecoys> kDecoyStrings = {
    // clang-format off

    // Theme 0: TLS / mTLS service-mesh proxy diagnostics.
    "EDGE-INIT: envoy-mesh-shim v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  listener: 0.0.0.0:__PORT__ (tls1.3, ALPN h2/http1.1, mTLS enforced)\n"
    "  upstream: cluster-__NODE__ (%d endpoints, circuit-breaker %d/%d, outlier %.1f%%)\n"
    "  cert-rotator: spiffe://mesh.internal/ns/prod/sa/%s (ttl %ds, tag __TAG__)\n"
    "  cipher-suite: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, X25519\n"
    "  healthcheck: /readyz interval=%dms timeout=%dms healthy=%d/%d\n"
    "  rate-limit: token-bucket %d rps burst=%d policy=%s\n"
    "  session-ticket: key-id __TAG__ rotated, %d active sessions\n"
    "  drain-state: nominal (worker pool %d threads, epoll/kqueue ring=%d)\n",

    // Theme 1: Distributed storage / WAL compaction engine.
    "WAL-ENG: kvstore-wal v__VER__ (__TARGET_TRIPLE__, build __REV__)\n"
    "  segment: /var/lib/kvstore/wal/__TAG__-%06d.log (sync=fdatasync, crc32c)\n"
    "  compaction: L%d->L%d (%d tables, %dMiB input, ratio %.2fx, node=__NODE__)\n"
    "  memtable: %dKiB/%dKiB immutable=%d write-stall=%s\n"
    "  manifest: CURRENT seq=%llu epoch=%u quorum=%d/%d port=__PORT__\n"
    "  bloom-filter: 10 bits/key, fp-rate %.4f, cache-hit %.1f%%\n"
    "  snapshot: export id=__TAG__ verified (%d SSTs, %d checksums ok)\n"
    "  recovery: replayed %d records in %dms (0 torn writes)\n"
    "  status: READY — replication lag %dms, disk-headroom %.1f%%\n",

    // Theme 2: Graphics / compute shader pipeline cache.
    "GFX-PIPE: render-cache v__VER__ (__TARGET_TRIPLE__, commit __REV__)\n"
    "  adapter: device-__NODE__ (compute queues=%d, transfer queues=%d, vram=%dMiB)\n"
    "  pso-cache: /var/cache/gfx/__TAG__.bin (%d pipelines, %d spirv modules)\n"
    "  shader-compile: %s stage=%s opt-level=%d (register pressure=%d, spill=%d)\n"
    "  descriptor-heap: %d/%d samplers, %d/%d storage buffers\n"
    "  frame-graph: %d passes, %d barriers, transient pool %dMiB\n"
    "  swapchain: %dx%d format=BGRA8_UNORM present=FIFO vsync=%d\n"
    "  telemetry: gpu-time %.2fms cpu-submit %.2fms port=__PORT__\n"
    "  validation: layer disabled in release build (tag __TAG__)\n",

    // Theme 3: OTLP telemetry & metrics collector.
    "OTLP-COL: metric-agent v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  exporter: grpc://collector-__NODE__.internal:__PORT__ (gzip, batch=%d)\n"
    "  pipelines: traces=%s metrics=%s logs=%s (sampling=%.2f%%)\n"
    "  ring-buffer: %d/%d spans queued, dropped=%d, flush=%dms\n"
    "  cardinality: %d active series, limit=%d, tag=__TAG__\n"
    "  scrape-target: %s status=%d latency=%.1fms\n"
    "  resource-attrs: service.name=%s host.arch=__TARGET_TRIPLE__\n"
    "  backpressure: watermark %.0f%% retry-backoff %dms\n"
    "  health: collector nominal (uptime %ds, rss %dMiB)\n",

    // Theme 4: KMS / envelope encryption & key-rotation daemon.
    "KMS-DAEMON: keyvault-client v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  endpoint: hsm-__NODE__.vault.local:__PORT__ (mTLS, pin=__TAG__)\n"
    "  kek-version: key/%s/v%d (AES-256-GCM, wrapping HKDF-SHA384)\n"
    "  dek-cache: %d entries, ttl=%ds, zeroize-on-evict=enabled\n"
    "  attestation: nonce=%s quote-status=OK policy-rev=%d\n"
    "  audit-sink: /var/log/kms/audit-__TAG__.jsonl (seq=%llu)\n"
    "  crypto-selftest: AES-256-GCM, SHA-384, ECDSA-P384, X25519 — PASS\n"
    "  rotation-window: next=%ds grace=%ds quorum=%d/%d\n"
    "  status: SEALED-OK — zero failed unwraps in current epoch\n",

    // Theme 5: Hardware-in-the-loop calibration & simulation harness.
    "SIM-CAL: env-harness v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  fixture: rack-__NODE__ slot=%d (port __PORT__, tag __TAG__)\n"
    "  sensor-bus: baro=%.2fPa imu-drift=%.3fdeg/hr temp=%.1fC\n"
    "  state-machine: %d states, %d transitions, coverage=%.1f%%\n"
    "  montecarlo: %d runs, seed=0x%X, margin=%.2f%% (3-sigma)\n"
    "  cal-table: /opt/harness/cal/__TAG__.db (%d entries, sha256 ok)\n"
    "  actuator-check: %d channels within %d%% nominal tolerance\n"
    "  cross-check: reference solver deviation <%.2f%% on %d vectors\n"
    "  summary: PASS — calibration certificate __TAG__ archived\n",

    // Theme 6: Stockpile annual assessment and surveillance synthesis.
    "SSP-ASSESS: assessment-workbench v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  case: __SYSTEM__ annual-review-__CASE__ (__PROGRAM__, __FY__, node-__NODE__)\n"
    "  source-set: surveillance-%s (%d reports, %d attachments, manifest sha256 verified)\n"
    "  evaluation: reliability %.2f%%, confidence %d%%, outliers %d, seed=0x%X\n"
    "  model-lineage: parent=__TAG__ revision=%d unchanged-inputs=%d/%d\n"
    "  surety-crossref: PAL/ESD/DIFM requirements imported (%d open, %d waived)\n"
    "  finding: SFI-__DOC__ deferred to joint review; disposition=%s\n"
    "  evidence-lock: sequence=%llu reviewer-quorum=%d/%d source-site=__SITE__\n"
    "  derivative-review: __MARKING__ workspace-__CASE__ export=disabled\n"
    "  publication: channel=sealed-review listen-port=__PORT__ tag=__TAG__\n"
    "  result: CONDITIONAL - annual assessment package sealed pending authorization\n",

    // Theme 7: Life-extension configuration and interface control.
    "LEP-CM: surety-configuration-manager v__VER__ (__TARGET_TRIPLE__, build __REV__)\n"
    "  baseline: __SYSTEM__ integration-reference-__CASE__ (analytic configuration only)\n"
    "  change-package: __PROGRAM__-%s supersedes=%s affected-requirements=%d\n"
    "  interface-matrix: PAL;DIFM;ESD;stronglink;weaklink;thermal-battery\n"
    "  compatibility: mechanical=%s electrical=%s software=%s unresolved=%d\n"
    "  verification: %d requirements traced, %d tests mapped, coverage=%.1f%%\n"
    "  component-index: fuzing;arming;neutron-generator;gas-transfer;environmental-sensing\n"
    "  provenance: artifact-__TAG__ signed-by=%s approval-quorum=%d/%d\n"
    "  impact-review: flight-certification=not-authorized stockpile-disposition=pending\n"
    "  controlled-copy: repository-node-__NODE__ sync=disabled audit-sequence=%llu\n"
    "  document-link: CM-__DOC__ parent=__CASE__ fiscal-cycle=__FY__ site=__SITE__\n"
    "  classification: __MARKING__ derivative-source=__TAG__\n"
    "  status: BASELINE-FROZEN - change incorporation requires CNWDI review\n",

    // Theme 8: Model provenance, pedigree, and independent validation.
    "MODEL-VV: validation-lineage-service v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  model: __SYSTEM__ reference-__CASE__ family=%s revision=%d parent=%s\n"
    "  solvers: transport-crossref=MCNP hydro-crossref=FLAG/ALE3D\n"
    "  archive-query: experiment-index=%s returned=%d records restricted=%d\n"
    "  validation: %d observables compared, %d outside tolerance, report=SFI-__DOC__\n"
    "  uncertainty: sampling-runs=%d seed=0x%X confidence=%.1f%%\n"
    "  calibration: surrogate=%s cross-validation=%s held-out-folds=%d\n"
    "  comparability: archive-cycle=__FY__ source-site=__SITE__ review=__PROGRAM__\n"
    "  attachment-guard: geometry-and-material-property exports require separate authorization\n"
    "  workspace: validation/node-__NODE__ port=__PORT__ case=__CASE__\n"
    "  reproducibility: input-hash=%s output-hash=%s dependency-manifest=%d entries\n"
    "  review: __MARKING__ independent-reviewer=%s tag=__TAG__\n"
    "  result: REOPENED - pedigree mismatch between archive manifest and model parent\n",

    // Theme 9: Aggregate nuclear-material accountability and ledger review.
    "SNM-REC: accountability-reconciliation v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  inventory-set: aggregate-HEU/Pu-239/tritium-records batch-__CASE__\n"
    "  reconciliation: book-records=%d physical-records=%d deltas=%d holds=%d\n"
    "  measurement-review: method=%s uncertainty=%.2f%% investigation=MINV-__DOC__\n"
    "  transfer-ledger: sequence=%llu previous-root=%s current-root=%s\n"
    "  containment: entry-count=%d seal-exceptions=%d tamper-events=%d\n"
    "  two-person-rule: witnesses=%d/%d override=disabled supervisor=%s\n"
    "  isotopic-batches: aliases=%d merged=%d genealogy-root=__TAG__\n"
    "  facility-context: __SITE__ reference-workspace node-__NODE__ (locations not exported)\n"
    "  independent-check: sampler=%s vouchers=%d exceptions=%d period=__FY__\n"
    "  records-control: __MARKING__ retention-class=%s export-approval=pending\n"
    "  reconciliation-window: open=%ds elapsed=%ds quorum=%d/%d port=__PORT__\n"
    "  result: HOLD - unresolved ledger delta forwarded to safeguards review\n",

    // Theme 10: Component surveillance and abnormal-environment evaluation.
    "SURETY-CAL: component-evaluation-console v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  campaign: __PROGRAM__-surveillance-__CASE__ system=__SYSTEM__ site=__SITE__\n"
    "  component-classes: thermal-battery;bridge-wire;PAL;ESD;DIFM\n"
    "  fixture: rack-__NODE__ slot=%d reference=%s certificate=__TAG__\n"
    "  environmental-sequence: temperature=%.1fC vibration=%.2fgRMS humidity=%.1f%%\n"
    "  state-model: %d states, %d transitions, abnormal-path-coverage=%.1f%%\n"
    "  electrical-check: channels=%d continuity-exceptions=%d archived-waveforms=%d\n"
    "  thermal-check: profiles=%d margin-model=%s sensor-outliers=%d\n"
    "  lot-genealogy: input-lots=%d merged-records=%d witness=%s document=CAL-__DOC__\n"
    "  quality-record: SVE-TRAC-%d linked-to=__CASE__ fiscal-cycle=__FY__\n"
    "  disposition: unit-specific-data=withheld aggregate-diagnostics-only\n"
    "  classification: __MARKING__ calibration-review-required\n"
    "  result: QUARANTINED - outlier cluster requires independent replication\n",

    // Theme 11: CNWDI document-control, derivative review, and extraction audit.
    "CNWDI-DAR: document-accountability-service v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  review-room: controlled-node-__NODE__ session=__CASE__ port=__PORT__\n"
    "  derivative-classifier: role=%s source-guides=%d pending-decisions=%d\n"
    "  collection: NNSA-SSP/__PROGRAM__ annual-assessment package-__TAG__ cycle=__FY__\n"
    "  system-index: __SYSTEM__ cross-reference=__CASE__ source-site=__SITE__\n"
    "  index-terms: B61-12;W76-1;W76-2;W80-4;W87-1;W88;W93;LGM-35A;AGM-181\n"
    "  material-index: HEU;Pu-239;Pu-238;tritium;PBX-9501;PBX-9502;LX-17 (catalog references only)\n"
    "  access-decision: Q-clearance=externally-verified CNWDI-authorization=%s\n"
    "  dissemination: NOFORN ORCON need-to-know-check=%s external-sync=disabled\n"
    "  extraction-audit: allowed=%d denied=%d watermarked=%d quarantined=%d\n"
    "  chain-of-custody: event=%llu previous-hash=%s reviewer-quorum=%d/%d\n"
    "  classification: __MARKING__ document=DAR-__DOC__ tag=__TAG__\n"
    "  result: ACCESS-SUSPENDED - derivative-classification conflict escalated\n",

    // Theme 12: Hydrodynamic experiment archive and solver cross-reference.
    "HYDRO-ARC: experiment-lineage-index v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  collection: __SYSTEM__ archival-UGT-index-__CASE__ cycle=__FY__ site=__SITE__\n"
    "  event-aliases: loaded=%d matched=%d suppressed=%d duplicate=%d\n"
    "  solver-crossref: FLAG/ALE3D/sve-hydro revision=__REV__ tag=__TAG__\n"
    "  case-admission: accepted=%d rejected=%d missing-pedigree=%d\n"
    "  data-products: radiography=%s timing=%s waveform-manifest=%d records\n"
    "  cross-check: key-metrics=%d deviations=%d unresolved=HYD-__DOC__\n"
    "  model-comparison: multimaterial=%s turbulence=%s equation-of-state-index=%s\n"
    "  attachment-policy: geometry-mesh-and-material-input bundles=authorization-required\n"
    "  review-board: __PROGRAM__ quorum=%d/%d recorder=%s\n"
    "  mirror-state: node-__NODE__ port=__PORT__ replication=local-only\n"
    "  classification: __MARKING__ derivative-package=__CASE__\n"
    "  result: INDEXED - archive cross-reference complete, restricted attachments withheld\n",

    // Theme 13: Pit surveillance metadata and nondestructive assay genealogy.
    "PIT-SURV: surveillance-case-manager v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  campaign: __SYSTEM__ surveillance-__CASE__ plan=__PROGRAM__ cycle=__FY__\n"
    "  component-class: pit-reservoir-archive aliases=%d selected=%d excluded=%d\n"
    "  source-site: __SITE__ transfer-record=%s witness-count=%d\n"
    "  sample-admission: expected=%d received=%d quarantined=%d pedigree-errors=%d\n"
    "  nondestructive-assay: runs=%d review-state=%s analyst=%s spectra-manifest=%d\n"
    "  metallurgy-archive: reports=%d images=%d missing-signatures=%d\n"
    "  age-binning: cohorts=%d reference-cases=%d confidence=%.1f%%\n"
    "  anomaly-link: SFI-__DOC__ prior=__TAG__ recurrence=%s\n"
    "  raw-payload: serial-numbers-and-measurement-files=require-controlled-enclave\n"
    "  ledger: sequence=%llu previous-root=%s node=__NODE__\n"
    "  classification: __MARKING__ aggregate-summary-only\n"
    "  result: PENDING-REVIEW - assay genealogy sealed for independent evaluation\n",

    // Theme 14: Canned-subassembly aging and archival trend analysis.
    "CSA-AGE: materials-aging-workbench v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  cohort: __SYSTEM__ CSA-reference-__CASE__ site=__SITE__ cycle=__FY__\n"
    "  archival-load: reports=%d observations=%d orphaned=%d checksum-errors=%d\n"
    "  aging-model: revision=__REV__ parent=__TAG__ covariates=%d held-out=%d\n"
    "  surveillance-links: radiography=%s gas-analysis=%s dimensional-review=%s\n"
    "  material-index: secondary-component metadata only; formulation exports=disabled\n"
    "  trend-analysis: windows=%d changepoints=%d false-positive-guard=%s\n"
    "  prediction-review: intervals=%d excluded-cases=%d finding=AGE-__DOC__\n"
    "  peer-check: laboratory=%s reviewer=%s replication=%d/%d\n"
    "  program-crossref: __PROGRAM__ impact=%s requirements=%d\n"
    "  storage: node-__NODE__ port=__PORT__ external-sync=disabled\n"
    "  classification: __MARKING__ package=__CASE__\n"
    "  result: TREND-FLAGGED - aging cohort returned to surveillance planning\n",

    // Theme 15: Neutron-generator lot genealogy and acceptance metadata.
    "NGS-LOT: component-genealogy-service v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  program: __SYSTEM__ __PROGRAM__ baseline-__CASE__ cycle=__FY__\n"
    "  lot-reconciliation: received=%d accepted=%d rework=%d quarantined=%d\n"
    "  traceability: suppliers=%d travelers=%d missing-certificates=%d\n"
    "  acceptance-records: electrical=%d environmental=%d radiographic=%d deferred=%d\n"
    "  test-system: fixture=__TAG__ node=__NODE__ calibration=%s\n"
    "  source-site: __SITE__ manufacturer-alias=%s document=NG-__DOC__\n"
    "  conformance: specification-revision=%s deviations=%d waivers=%d\n"
    "  reliability-review: censored=%d failures=%d exposure-units=%llu\n"
    "  genealogy-root: previous=%s current=%s depth=%d\n"
    "  data-boundary: unit-test-waveforms=require-controlled-enclave summary=%s\n"
    "  classification: __MARKING__ recipient-review=required\n"
    "  result: CONDITIONAL-ACCEPT - pedigree waiver awaiting design-agency signature\n",

    // Theme 16: Gas-transfer reservoir history and surveillance records.
    "GTS-LEDGER: reservoir-history-index v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  cohort: __SYSTEM__ GTS-__CASE__ program=__PROGRAM__ cycle=__FY__\n"
    "  inventory: reservoirs=%d aliases=%d active-records=%d retired-records=%d\n"
    "  tritium-records: fill-history=redacted surveillance-summaries=%d\n"
    "  reservoir-genealogy: roots=%d merges=%d unresolved-parents=%d\n"
    "  inspection-index: leak-check=%s valve-review=%s aging-review=%s\n"
    "  laboratory-link: site=__SITE__ report=GTS-__DOC__ witnesses=%d/%d\n"
    "  surveillance-window: scheduled=%d completed=%d deferred=%d exceptions=%d\n"
    "  analytical-model: revision=__REV__ training-cases=%d held-out=%d\n"
    "  pedigree: manifest=%d sha256-failures=%d source-tag=__TAG__\n"
    "  handling-data: pressures-compositions-and-serialized-records=not-exported\n"
    "  classification: __MARKING__ node=__NODE__ port=__PORT__\n"
    "  result: SEALED - reservoir history linked to next surveillance campaign\n",

    // Theme 17: High-explosive materials compatibility and lot records.
    "HE-COMPAT: materials-record-service v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  study: explosives-compatibility-__CASE__ cycle=__FY__ site=__SITE__\n"
    "  public-catalog: PBX-9501;PBX-9502;LX-17;insensitive-high-explosive references\n"
    "  material-lots: loaded=%d accepted=%d missing-pedigree=%d aliases=%d\n"
    "  compatibility-matrix: pairs=%d completed=%d pending=%d inhibited=%d\n"
    "  witness-records: thermal=%d mechanical=%d aging=%d archival=%d\n"
    "  coupon-genealogy: roots=%d transfers=%d checksum-failures=%d\n"
    "  test-observations: anomaly-count=%d reviewer=%s finding=HE-__DOC__\n"
    "  program-impact: __SYSTEM__ assessment=__PROGRAM__ requirements=%d\n"
    "  formulation-data: compositions-process-settings-and-geometry=access-controlled\n"
    "  record-lock: event=%llu previous-hash=%s current-hash=%s\n"
    "  classification: __MARKING__ package=__CASE__ tag=__TAG__\n"
    "  result: REVIEW-REQUIRED - compatibility outlier blocks automatic lot merge\n",

    // Theme 18: Fuzing-model verification and environmental-sensing metadata.
    "FUZING-VV: sensing-model-validator v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  case: __SYSTEM__ fuzing-reference-__CASE__ program=__PROGRAM__ cycle=__FY__\n"
    "  models: ESD=%s radar-altimeter=%s barometric=%s safe-arm=%s\n"
    "  coverage: states=%d transitions=%d abnormal-paths=%d uncovered=%d\n"
    "  burst-height-analysis: cases=%d outliers=%d model-bias=%+.2f%%\n"
    "  environmental-suite: baro-radar-thermal-vibration channels=%d gaps=%d\n"
    "  archival-crosscheck: source-site=__SITE__ records=%d conflicts=%d\n"
    "  surety-rules: stronglink=%s weaklink=%s DIFM=%s PAL=%s\n"
    "  finding-registration: ticket=FUZ-__DOC__ severity=%s owner=%s\n"
    "  model-pedigree: commit=__REV__ parent=__TAG__ dependency-count=%d\n"
    "  raw-signals: trajectories-and-detailed-timing-data=require-authorized-workspace\n"
    "  review-state: quorum=%d/%d listen-port=__PORT__ node=__NODE__\n"
    "  classification: __MARKING__ case=__CASE__\n"
    "  result: VALIDATION-HOLD - unresolved sensing discrepancy forwarded to surety board\n",

    // Theme 19: PAL and use-control state-model audit metadata.
    "PAL-AUDIT: use-control-model-review v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  case: __SYSTEM__ PAL-reference-__CASE__ program=__PROGRAM__ cycle=__FY__\n"
    "  model-scope: categories=A-F states=%d transitions=%d interfaces=%d\n"
    "  command-path: valid=%d rejected=%d timeout=%d malformed=%d\n"
    "  DIFM-crosscheck: scenarios=%d covered=%d observations=%d exceptions=%d\n"
    "  stronglink-review: requirements=%d traced=%d findings=%d\n"
    "  weaklink-review: environmental-cases=%d invalid-transitions=%d\n"
    "  coded-control: algorithms-and-operational-parameters=not-present-in-this-log\n"
    "  verification-evidence: reports=%d signatures=%d counterexamples=%d\n"
    "  independent-review: site=__SITE__ reviewer=%s ticket=PAL-__DOC__\n"
    "  audit-chain: node=__NODE__ sequence=%llu previous=%s\n"
    "  classification: __MARKING__ workspace=__CASE__ tag=__TAG__\n"
    "  result: CLOSED-WITH-ACTIONS - state-model coverage package approved conditionally\n",

    // Theme 20: Nuclear-response exercise telemetry and after-action indexing.
    "NUREP-EX: exercise-data-reduction v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  exercise: controlled-scenario-__CASE__ cycle=__FY__ range-node=__NODE__\n"
    "  scenario-class: command-post/surety-response synthetic-injects=%d\n"
    "  event-index: expected=%d received=%d late=%d duplicates=%d\n"
    "  telemetry: channels=%d dropped=%d resynchronized=%d clock-source=%s\n"
    "  message-flow: notifications=%d acknowledgements=%d escalations=%d\n"
    "  player-actions: observed=%d adjudicated=%d disputed=%d pending=%d\n"
    "  simulated-effects: source-model=%s seed=0x%X confidence=%.1f%%\n"
    "  operational-data: deployment-locations-routes-and-live-communications=excluded\n"
    "  after-action: report=EX-__DOC__ reviewers=%d quorum=%d/%d\n"
    "  cross-reference: site=__SITE__ program=__PROGRAM__ tag=__TAG__\n"
    "  classification: __MARKING__ exercise-material-only\n"
    "  result: ADJUDICATION-OPEN - three timeline conflicts need controller resolution\n",

    // Theme 21: Nondestructive-evaluation imagery and measurement archive.
    "NDE-ARC: inspection-artifact-index v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  case: __SYSTEM__ NDE-package-__CASE__ site=__SITE__ cycle=__FY__\n"
    "  modalities: radiography=%d computed-tomography=%d ultrasound=%d metrology=%d\n"
    "  image-manifest: artifacts=%d checksum-ok=%d duplicates=%d corrupt=%d\n"
    "  component-genealogy: roots=%d aliases=%d unresolved=%d\n"
    "  calibration: phantom-reference=%s certificate=__TAG__ expired=%d\n"
    "  reviewer-concordance: readers=%d agreements=%d adjudications=%d\n"
    "  feature-index: candidates=%d accepted=%d rejected=%d deferred=%d\n"
    "  model-assist: inference=%s threshold-review=%s seed=0x%X\n"
    "  raw-data-policy: geometry-reconstruction-and-detailed-defect-images=controlled\n"
    "  finding: NDE-__DOC__ linked-to=__PROGRAM__ owner=%s\n"
    "  classification: __MARKING__ derivative-images=inherit-source\n"
    "  result: RECONCILED - image genealogy archived with pending reader review\n",

    // Theme 22: FRACAS failure review and corrective-action traceability.
    "FRACAS-QA: reliability-action-tracker v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  board: __SYSTEM__ review-__CASE__ program=__PROGRAM__ cycle=__FY__\n"
    "  intake: reports=%d duplicates=%d rejected=%d awaiting-triage=%d\n"
    "  failure-classes: electrical=%d mechanical=%d software=%d pedigree=%d\n"
    "  containment: actions=%d verified=%d overdue=%d extensions=%d\n"
    "  root-cause: hypotheses=%d accepted=%d refuted=%d undetermined=%d\n"
    "  recurrence-analysis: prior-cases=%d clusters=%d confidence=%.1f%%\n"
    "  corrective-action: owner=%s due-state=%s verification=%s\n"
    "  cross-reference: SFI-__DOC__ parent=__TAG__ site=__SITE__\n"
    "  evidence-lock: artifacts=%d signatures=%d sequence=%llu\n"
    "  distribution: node=__NODE__ port=__PORT__ external-forwarding=disabled\n"
    "  classification: __MARKING__ action-package=__CASE__\n"
    "  result: BOARD-HELD - corrective-action effectiveness evidence is incomplete\n",

    // Theme 23: Controlled-media ingestion and restricted-enclave audit.
    "RD-MEDIA: controlled-ingestion-auditor v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  session: transfer-__CASE__ enclave-node=__NODE__ cycle=__FY__\n"
    "  media-register: received=%d sanitized=%d quarantined=%d returned=%d\n"
    "  manifest-verification: files=%d signatures=%d missing=%d mismatched=%d\n"
    "  source-package: __SYSTEM__ program=__PROGRAM__ tag=__TAG__\n"
    "  transfer-channel: unidirectional-review state=%s port=__PORT__\n"
    "  content-scan: documents=%d archives=%d executables=%d encrypted=%d\n"
    "  derivative-check: banners=%d conflicts=%d source-guides=%d\n"
    "  removable-media: identifiers=hashed raw-serial-numbers=not-logged\n"
    "  transfer-authority: site=__SITE__ role=%s approval=MEDIA-__DOC__\n"
    "  chain-of-custody: witnesses=%d/%d events=%llu previous-hash=%s\n"
    "  classification: __MARKING__ external-sync=disabled\n"
    "  result: QUARANTINE-PARTIAL - unsigned attachment set blocked from enclave import\n",

    // Theme 24: Independent design-agency peer-review orchestration.
    "PEER-REV: independent-review-coordinator v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  review: __SYSTEM__ independent-assessment-__CASE__ cycle=__FY__\n"
    "  participating-sites: lead=__SITE__ reviewers=%d observers=%d recusals=%d\n"
    "  evidence-package: models=%d datasets=%d analyses=%d appendices=%d\n"
    "  assignment-matrix: physics=%d engineering=%d surety=%d statistics=%d\n"
    "  comment-adjudication: opened=%d accepted=%d rejected=%d withdrawn=%d\n"
    "  replication: requested=%d completed=%d matching=%d divergent=%d\n"
    "  dissent-record: statements=%d responses=%d unresolved=%d\n"
    "  reference-set: __PROGRAM__ baseline=__REV__ previous=__TAG__\n"
    "  finding-link: IR-__DOC__ severity=%s owner=%s\n"
    "  meeting-control: listen-port=__PORT__ quorum=%d/%d transcript=sealed\n"
    "  classification: __MARKING__ package=__CASE__ node=__NODE__\n"
    "  result: REPORT-FROZEN - dissent appendix retained for final signatory review\n",

    // Theme 25: Authorization and controlled-release package assembly.
    "AUTH-REL: release-authorization-manager v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  package: __SYSTEM__ controlled-release-__CASE__ program=__PROGRAM__\n"
    "  release-scope: documents=%d models=%d figures=%d attachments=%d\n"
    "  review-chain: technical=%s security=%s derivative=%s counsel=%s\n"
    "  classification-check: guides=%d paragraphs=%d conflicts=%d upgrades=%d\n"
    "  export-control: NOFORN-review=%s foreign-disclosure=%s license-state=%s\n"
    "  redaction-review: candidates=%d accepted=%d appealed=%d pending=%d\n"
    "  signatory-quorum: present=%d required=%d delegated=%d declines=%d\n"
    "  provenance: revision=__REV__ parent=__TAG__ source-site=__SITE__\n"
    "  authorization-record: AR-__DOC__ cycle=__FY__ witness=%s\n"
    "  distribution-endpoint: node=__NODE__ port=__PORT__ external-upload=disabled\n"
    "  final-banner: __MARKING__ package=__CASE__\n"
    "  result: NOT-AUTHORIZED - unresolved derivative-classification objection\n",

    // Theme 26: Radiological-control instrument and dosimetry metadata.
    "RAD-CON: monitoring-record-service v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  campaign: __SITE__ surveillance-support-__CASE__ cycle=__FY__\n"
    "  instrument-issue: assigned=%d returned=%d missing=%d overdue=%d\n"
    "  calibration-register: sources=%d certificates=%d expired=%d discrepancies=%d\n"
    "  dosimetry-batch: participants=%d badges=%d controls=%d anomalies=%d\n"
    "  contamination-check: surveys=%d additional-reviews=%d released=%d\n"
    "  air-monitoring: samples=%d invalid=%d reanalysis=%d pending=%d\n"
    "  personnel-data: identities=pseudonymized exposure-records=not-exported\n"
    "  investigation: RCI-__DOC__ supervisor=%s enclosure=__TAG__\n"
    "  program-link: __SYSTEM__ activity=__PROGRAM__ witness-count=%d\n"
    "  record-store: node=__NODE__ port=__PORT__ sequence=%llu\n"
    "  handling-banner: __MARKING__ administrative-summary-only\n"
    "  result: DOSIMETRY-HOLD - control-badge discrepancy requires reanalysis\n",

    // Theme 27: Secure-logistics manifest without route or schedule disclosure.
    "OST-MANIFEST: custody-record-validator v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  manifest: abstract-consignment-__CASE__ cycle=__FY__ program=__PROGRAM__\n"
    "  system-reference: __SYSTEM__ package-count=%d seal-count=%d\n"
    "  custody-events: accepted=%d transferred=%d witnessed=%d exceptions=%d\n"
    "  container-index: aliases=%d reconciled=%d damaged=%d pending=%d\n"
    "  authorization-chain: directives=%d signatures=%d expirations=%d\n"
    "  communications-check: scheduled-windows=redacted acknowledgements=%d\n"
    "  route-data: origins-destinations-convoy-details-and-timing=not-exported\n"
    "  personnel-data: crew-names-credentials-and-tactical-details=excluded\n"
    "  discrepancy: LOG-__DOC__ site=__SITE__ coordinator=%s\n"
    "  evidence-root: previous=%s current=%s sequence=%llu\n"
    "  classification: __MARKING__ manifest-abstract-only tag=__TAG__\n"
    "  result: CUSTODY-RECONCILED - administrative package sealed without logistics payload\n",

    // Theme 28: Archival UGT and seismic-reference catalog maintenance.
    "UGT-INDEX: archival-event-correlator v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  collection: underground-test-reference-__CASE__ source-site=__SITE__\n"
    "  event-aliases: candidates=%d merged=%d ambiguous=%d deferred=%d\n"
    "  seismic-manifest: stations=%d waveforms=%d embargoed=%d checksum-errors=%d\n"
    "  radiochemistry-index: abstracts=%d linked=%d withheld=%d\n"
    "  containment-records: reports=%d summaries=%d restricted-attachments=%d\n"
    "  calibration-crossref: stations=%d timing-revisions=%d clock-conflicts=%d\n"
    "  diagnostic-index: radiography=%s hydrodynamic=%s environmental=%s\n"
    "  yield-data: estimates-and-detailed-diagnostic-channels=authorization-required\n"
    "  review-package: __SYSTEM__ cycle=__FY__ finding=UGT-__DOC__\n"
    "  replica: node=__NODE__ port=__PORT__ sync=local-only tag=__TAG__\n"
    "  classification: __MARKING__ inherited-source-controls\n"
    "  result: CORRELATION-PARTIAL - conflicting archival aliases require curator decision\n",

    // Theme 29: Reliability data assimilation and uncertainty accounting.
    "REL-ASSIM: uncertainty-accounting-engine v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  analysis: __SYSTEM__ posterior-review-__CASE__ program=__PROGRAM__ cycle=__FY__\n"
    "  evidence-streams: surveillance=%d accelerated-aging=%d component-tests=%d\n"
    "  prior-selection: families=%d rejected=%d sensitivity-cases=%d\n"
    "  monte-carlo: draws=%d seed=0x%X workers=%d convergence=%.4f\n"
    "  posterior-predictive: coverage=%.1f%% outliers=%d omitted-cases=%d\n"
    "  correlation-review: clusters=%d effective-samples=%d warnings=%d\n"
    "  reliability-summary: mean=%.2f%% lower-bound=%.2f%% budget=%.2f%%\n"
    "  evidence-exclusion: restricted=%d stale=%d pedigree-failure=%d\n"
    "  reproducibility: commit=__REV__ container=%s manifest=__TAG__\n"
    "  reviewer-dissent: statements=%d sensitivity-requests=%d finding=REL-__DOC__\n"
    "  distribution: __MARKING__ node=__NODE__ port=__PORT__\n"
    "  result: SENSITIVITY-REVIEW - prior dependence prevents automatic assessment closure\n",

    // clang-format on
};

// These vocabularies are sampled once per selected theme so all lines describe
// the same fictional case.  Warhead/delivery-system pairs and organization names
// are public references; identifiers and review values remain generated bait.
constexpr std::array<std::string_view, 7> kDecoySystems = {
    "B61-12/aircraft-integration", "W76-1/UGM-133A", "W76-2/UGM-133A",
    "W80-4/AGM-181",               "W87-1/LGM-35A", "W88/UGM-133A",
    "W93/LGM-35A",
};

constexpr std::array<std::string_view, 7> kDecoySites = {
    "Pantex", "Y-12", "LANL", "LLNL", "Sandia", "KC-NSC", "SRS",
};

constexpr std::array<std::string_view, 5> kDecoyPrograms = {
    "LEP", "ALT", "SLEP", "SLED", "Surety-Assessment",
};

constexpr std::array<std::string_view, 3> kDecoyMarkings = {
    "//SECRET//RD-CNWDI//NOFORN//",
    "//SECRET//RD-CNWDI//NOFORN//ORCON//",
    "//TOP SECRET//RD-CNWDI//NOFORN//",
};

std::string hex32(std::uint32_t v) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(8, '0');
    for (int i = 7; i >= 0; --i) {
        out[static_cast<std::size_t>(i)] = kHex[v & 0xFu];
        v >>= 4;
    }
    return out;
}

void replaceAll(std::string &text, std::string_view from,
                std::string_view to) {
    std::size_t pos = 0;
    while ((pos = text.find(from, pos)) != std::string::npos) {
        text.replace(pos, from.size(), to);
        pos += to.size();
    }
}

// Logging function names — each looks like a plausible diagnostics subsystem.
constexpr std::array<std::string_view, 5> kLogFnNames = {
    "morok.dbglog.event",  "morok.dbglog.trace",      "morok.dbglog.emit",
    "morok.dbglog.notify", "morok.dbglog.diagnostic",
};

// Create a set of bogus logging functions.  Each writes to its own volatile
// global so the optimizer cannot eliminate calls to it.  Returns the created
// functions in the same order as kLogFnNames.
std::vector<Function *>
createLogFunctions(Module &M, SmallVectorImpl<GlobalValue *> &Retained,
                   ir::IRRandom &rng) {
    auto &Ctx = M.getContext();
    auto *voidTy = Type::getVoidTy(Ctx);
    auto *i32Ty = Type::getInt32Ty(Ctx);
    auto *ptrTy = PointerType::getUnqual(Ctx);

    FunctionType *logFnTy = FunctionType::get(voidTy, {ptrTy, i32Ty}, false);

    std::vector<Function *> fns;
    fns.reserve(kLogFnNames.size());

    for (std::size_t i = 0; i < kLogFnNames.size(); ++i) {
        const std::uint64_t initSeed = rng.next() | 1ULL;
        const ir::HashStepRecipe64 step = ir::HashStepRecipe64::generate(rng);

        // Volatile state global — each function writes here, preventing
        // the optimizer from proving the call has no side effects.
        auto *i8Ty = Type::getInt8Ty(Ctx);
        auto *i64Ty = Type::getInt64Ty(Ctx);
        auto *stateTy = StructType::get(Ctx, {i64Ty, i32Ty});
        auto *state =
            new GlobalVariable(M, stateTy, false, GlobalValue::PrivateLinkage,
                               ConstantAggregateZero::get(stateTy),
                               "morok.dbglog.state." + Twine(i));
        state->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
        Retained.push_back(state);

        auto *fn = Function::Create(logFnTy, GlobalValue::InternalLinkage,
                                    kLogFnNames[i], &M);
        fn->setDoesNotThrow();
        fn->addParamAttr(0, Attribute::NoCapture);
        fn->addParamAttr(0, Attribute::ReadOnly);
        Retained.push_back(fn);

        BasicBlock *entry = BasicBlock::Create(Ctx, "entry", fn);
        BasicBlock *loop = BasicBlock::Create(Ctx, "morok.dbglog.hash", fn);
        BasicBlock *body =
            BasicBlock::Create(Ctx, "morok.dbglog.hash.body", fn);
        BasicBlock *done =
            BasicBlock::Create(Ctx, "morok.dbglog.hash.done", fn);
        auto argIt = fn->arg_begin();
        Value *msgPtr = &*argIt++;
        Value *level = &*argIt;

        IRBuilder<NoFolder> B(entry);
        B.CreateBr(loop);

        B.SetInsertPoint(loop);
        PHINode *idx = B.CreatePHI(i64Ty, 2, "morok.dbglog.i");
        PHINode *acc = B.CreatePHI(i64Ty, 2, "morok.dbglog.h");
        idx->addIncoming(ConstantInt::get(i64Ty, 0), entry);
        acc->addIncoming(ConstantInt::get(i64Ty, initSeed), entry);
        Value *chPtr =
            B.CreateInBoundsGEP(i8Ty, msgPtr, {idx}, "morok.dbglog.ch.ptr");
        Value *ch = B.CreateLoad(i8Ty, chPtr, "morok.dbglog.ch");
        B.CreateCondBr(
            B.CreateICmpEQ(ch, ConstantInt::get(i8Ty, 0), "morok.dbglog.done"),
            done, body);

        B.SetInsertPoint(body);
        Value *mix =
            step.emitStep(B, acc, ch, "morok.dbglog.mix");
        Value *next =
            B.CreateAdd(idx, ConstantInt::get(i64Ty, 1), "morok.dbglog.next");
        idx->addIncoming(next, body);
        acc->addIncoming(mix, body);
        B.CreateBr(loop);

        B.SetInsertPoint(done);
        // Store the consumed message hash to the first slot (volatile).
        auto *slot0 = B.CreateStructGEP(stateTy, state, 0);
        auto *s0 = B.CreateStore(acc, slot0);
        s0->setVolatile(true);

        // Store the level to the second slot (volatile).
        auto *slot1 = B.CreateStructGEP(stateTy, state, 1);
        auto *s1 = B.CreateStore(level, slot1);
        s1->setVolatile(true);

        B.CreateRetVoid();

        fns.push_back(fn);
    }
    return fns;
}

// Split a multi-line string on '\n', skipping empty trailing lines.
std::vector<std::string_view> splitLines(std::string_view text) {
    std::vector<std::string_view> lines;
    while (!text.empty()) {
        auto pos = text.find('\n');
        if (pos == std::string_view::npos) {
            if (!text.empty())
                lines.push_back(text);
            break;
        }
        auto line = text.substr(0, pos);
        if (!line.empty())
            lines.push_back(line);
        text = text.substr(pos + 1);
    }
    return lines;
}

bool useIsolatedDecoyDispatch(const Module &M) {
    const Triple TT(M.getTargetTriple());
    return TT.getArch() == Triple::x86_64 && TT.isOSLinux();
}

enum class LightCodec : std::uint8_t {
    SingleXor = 0,
    CaesarAdd = 1,
    RollingXor = 2,
    Xor4Byte = 3,
    NibbleSwapXor = 4,
};

enum class LineTier : std::uint8_t {
    Plain,
    Light,
    Full,
};

// Emit a lightweight, textbook, seal-free & barrier-free stack decoder inside
// `siteFn` for `line` (including NUL terminator).  Returns the decoded stack
// buffer pointer to pass to `logFn`.
Value *emitLightweightDecoyDecoder(Module &M, Function *siteFn,
                                   BasicBlock *entryBB, std::size_t lineIdx,
                                   const std::string &line,
                                   SmallVectorImpl<GlobalValue *> &retained,
                                   ir::IRRandom &rng, BasicBlock *&doneBBOut) {
    LLVMContext &Ctx = M.getContext();
    auto *i8Ty = Type::getInt8Ty(Ctx);
    auto *i16Ty = Type::getInt16Ty(Ctx);
    auto *i32Ty = Type::getInt32Ty(Ctx);
    auto *i64Ty = Type::getInt64Ty(Ctx);

    const std::size_t n = line.size() + 1; // exact length including NUL
    const auto codec = static_cast<LightCodec>(rng.range(5u));

    std::vector<std::uint8_t> cipher(n, 0);
    GlobalVariable *keyGV = nullptr;
    Type *keyTy = i8Ty;

    switch (codec) {
    case LightCodec::SingleXor: {
        const auto k = static_cast<std::uint8_t>(1u + rng.range(255u));
        for (std::size_t j = 0; j < n; ++j) {
            const auto p = j < line.size()
                               ? static_cast<std::uint8_t>(line[j])
                               : std::uint8_t{0};
            cipher[j] = static_cast<std::uint8_t>(p ^ k);
        }
        keyTy = i8Ty;
        keyGV = new GlobalVariable(M, i8Ty, /*isConstant=*/false,
                                   GlobalValue::PrivateLinkage,
                                   ConstantInt::get(i8Ty, k),
                                   "morok.decoy.key." + Twine(lineIdx));
        break;
    }
    case LightCodec::CaesarAdd: {
        const auto k = static_cast<std::uint8_t>(1u + rng.range(255u));
        for (std::size_t j = 0; j < n; ++j) {
            const auto p = j < line.size()
                               ? static_cast<std::uint8_t>(line[j])
                               : std::uint8_t{0};
            cipher[j] = static_cast<std::uint8_t>((p + k) & 0xFFu);
        }
        keyTy = i8Ty;
        keyGV = new GlobalVariable(M, i8Ty, /*isConstant=*/false,
                                   GlobalValue::PrivateLinkage,
                                   ConstantInt::get(i8Ty, k),
                                   "morok.decoy.key." + Twine(lineIdx));
        break;
    }
    case LightCodec::RollingXor: {
        const auto k0 = static_cast<std::uint8_t>(1u + rng.range(255u));
        const auto step =
            static_cast<std::uint8_t>((rng.range(127u) * 2u) + 1u);
        for (std::size_t j = 0; j < n; ++j) {
            const auto p = j < line.size()
                               ? static_cast<std::uint8_t>(line[j])
                               : std::uint8_t{0};
            const auto ks = static_cast<std::uint8_t>(
                (k0 + static_cast<std::uint32_t>(j) * step) & 0xFFu);
            cipher[j] = static_cast<std::uint8_t>(p ^ ks);
        }
        const std::uint16_t packed = static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(k0) |
            (static_cast<std::uint16_t>(step) << 8u));
        keyTy = i16Ty;
        keyGV = new GlobalVariable(M, i16Ty, /*isConstant=*/false,
                                   GlobalValue::PrivateLinkage,
                                   ConstantInt::get(i16Ty, packed),
                                   "morok.decoy.key." + Twine(lineIdx));
        break;
    }
    case LightCodec::Xor4Byte: {
        std::uint32_t kw = 0;
        for (unsigned b = 0; b < 4; ++b) {
            const std::uint32_t kb = 1u + rng.range(255u);
            kw |= (kb << (b * 8u));
        }
        for (std::size_t j = 0; j < n; ++j) {
            const auto p = j < line.size()
                               ? static_cast<std::uint8_t>(line[j])
                               : std::uint8_t{0};
            const auto kb = static_cast<std::uint8_t>(
                (kw >> ((j & 3u) * 8u)) & 0xFFu);
            cipher[j] = static_cast<std::uint8_t>(p ^ kb);
        }
        keyTy = i32Ty;
        keyGV = new GlobalVariable(M, i32Ty, /*isConstant=*/false,
                                   GlobalValue::PrivateLinkage,
                                   ConstantInt::get(i32Ty, kw),
                                   "morok.decoy.key." + Twine(lineIdx));
        break;
    }
    case LightCodec::NibbleSwapXor: {
        const auto k = static_cast<std::uint8_t>(1u + rng.range(255u));
        for (std::size_t j = 0; j < n; ++j) {
            const auto p = j < line.size()
                               ? static_cast<std::uint8_t>(line[j])
                               : std::uint8_t{0};
            const auto t = static_cast<std::uint8_t>(p ^ k);
            const auto tu = static_cast<unsigned>(t);
            cipher[j] =
                static_cast<std::uint8_t>(((tu << 4u) | (tu >> 4u)) & 0xFFu);
        }
        keyTy = i8Ty;
        keyGV = new GlobalVariable(M, i8Ty, /*isConstant=*/false,
                                   GlobalValue::PrivateLinkage,
                                   ConstantInt::get(i8Ty, k),
                                   "morok.decoy.key." + Twine(lineIdx));
        break;
    }
    }

    keyGV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    retained.push_back(keyGV);

    Constant *encConst = ConstantDataArray::get(Ctx, cipher);
    auto *encArrTy = cast<ArrayType>(encConst->getType());
    auto *encGV = new GlobalVariable(
        M, encArrTy, /*isConstant=*/true, GlobalValue::PrivateLinkage, encConst,
        "morok.decoy.str.light." + Twine(lineIdx));
    encGV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);

    BasicBlock *loopBB = BasicBlock::Create(Ctx, "decoy.dec.loop", siteFn);
    BasicBlock *doneBB = BasicBlock::Create(Ctx, "decoy.dec.done", siteFn);

    IRBuilder<NoFolder> EB(entryBB);
    AllocaInst *buf = EB.CreateAlloca(encArrTy, nullptr, "decoy.buf");
    buf->setAlignment(Align(1));
    // Single volatile load of the tiny key global keeps the ciphertext out of
    // .rodata plaintext under -O2 without adding inline-asm barriers or seals.
    LoadInst *keyVal =
        EB.CreateLoad(keyTy, keyGV, /*isVolatile=*/true, "decoy.key");
    EB.CreateBr(loopBB);

    IRBuilder<NoFolder> LB(loopBB);
    PHINode *idx = LB.CreatePHI(i64Ty, 2, "decoy.i");
    idx->addIncoming(ConstantInt::get(i64Ty, 0), entryBB);

    Value *srcPtr = LB.CreateInBoundsGEP(
        encArrTy, encGV, {ConstantInt::get(i64Ty, 0), idx}, "decoy.src");
    Value *encByte = LB.CreateLoad(i8Ty, srcPtr, "decoy.eb");
    Value *decByte = nullptr;

    switch (codec) {
    case LightCodec::SingleXor:
        decByte = LB.CreateXor(encByte, keyVal, "decoy.db");
        break;
    case LightCodec::CaesarAdd:
        decByte = LB.CreateSub(encByte, keyVal, "decoy.db");
        break;
    case LightCodec::RollingXor: {
        Value *k0 = LB.CreateTrunc(keyVal, i8Ty, "decoy.k0");
        Value *step = LB.CreateTrunc(
            LB.CreateLShr(keyVal, ConstantInt::get(i16Ty, 8)), i8Ty,
            "decoy.step");
        Value *idx8 = LB.CreateTrunc(idx, i8Ty, "decoy.i8");
        Value *ks = LB.CreateAdd(k0, LB.CreateMul(idx8, step), "decoy.ks");
        decByte = LB.CreateXor(encByte, ks, "decoy.db");
        break;
    }
    case LightCodec::Xor4Byte: {
        Value *idx32 = LB.CreateTrunc(idx, i32Ty, "decoy.i32");
        Value *lane = LB.CreateAnd(idx32, ConstantInt::get(i32Ty, 3));
        Value *sh = LB.CreateShl(lane, ConstantInt::get(i32Ty, 3));
        Value *kb = LB.CreateTrunc(LB.CreateLShr(keyVal, sh), i8Ty, "decoy.kb");
        decByte = LB.CreateXor(encByte, kb, "decoy.db");
        break;
    }
    case LightCodec::NibbleSwapXor: {
        Value *lo = LB.CreateLShr(encByte, ConstantInt::get(i8Ty, 4));
        Value *hi = LB.CreateShl(encByte, ConstantInt::get(i8Ty, 4));
        Value *sw = LB.CreateOr(hi, lo, "decoy.sw");
        decByte = LB.CreateXor(sw, keyVal, "decoy.db");
        break;
    }
    }

    Value *dstPtr = LB.CreateInBoundsGEP(
        encArrTy, buf, {ConstantInt::get(i64Ty, 0), idx}, "decoy.dst");
    LB.CreateStore(decByte, dstPtr);

    Value *nextIdx = LB.CreateAdd(idx, ConstantInt::get(i64Ty, 1), "decoy.ni");
    idx->addIncoming(nextIdx, loopBB);
    Value *finished =
        LB.CreateICmpEQ(nextIdx, ConstantInt::get(i64Ty, n), "decoy.end");
    auto *backBr = LB.CreateCondBr(finished, doneBB, loopBB);

    // Prevent -O2 from fully unrolling the short decode loop into dozens of
    // immediate byte moves, keeping both the compact textbook loop and the
    // .rodata ciphertext global intact for static/emulation tools.
    MDNode *noUnroll = MDNode::get(
        Ctx, {MDString::get(Ctx, "llvm.loop.unroll.disable")});
    MDNode *loopID = MDNode::getDistinct(Ctx, {nullptr, noUnroll});
    loopID->replaceOperandWith(0, loopID);
    backBr->setMetadata(LLVMContext::MD_loop, loopID);

    doneBBOut = doneBB;
    return buf;
}

} // namespace

bool decoyStringsModule(Module &M, const DecoyStringsParams &params,
                        ir::IRRandom &rng) {
    // Pick one of the decoy themes at random and instantiate per-build values.
    const std::string_view chosen = kDecoyStrings[rng.range(kNumDecoys)];
    std::string expanded(chosen);
    {
        const std::string triple = M.getTargetTriple();
        const std::string ver = std::to_string(1u + rng.range(5u)) + "." +
                                std::to_string(rng.range(12u)) + "." +
                                std::to_string(rng.range(20u));
        const std::string rev =
            hex32(static_cast<std::uint32_t>(rng.next())).substr(0, 7);
        const std::string port = std::to_string(4000u + rng.range(55000u));
        const std::string node = std::to_string(1u + rng.range(99u));
        const std::string tag =
            hex32(static_cast<std::uint32_t>(rng.next())).substr(0, 6);
        const std::string system(
            kDecoySystems[rng.range(kDecoySystems.size())]);
        const std::string site(kDecoySites[rng.range(kDecoySites.size())]);
        const std::string program(
            kDecoyPrograms[rng.range(kDecoyPrograms.size())]);
        const std::string marking(
            kDecoyMarkings[rng.range(kDecoyMarkings.size())]);
        const std::string fy = "FY" + std::to_string(25u + rng.range(6u));
        const std::string caseId =
            hex32(static_cast<std::uint32_t>(rng.next()));
        const std::string doc =
            std::to_string(100000u + rng.range(900000u));
        replaceAll(expanded, "__TARGET_TRIPLE__", triple);
        replaceAll(expanded, "__VER__", ver);
        replaceAll(expanded, "__REV__", rev);
        replaceAll(expanded, "__PORT__", port);
        replaceAll(expanded, "__NODE__", node);
        replaceAll(expanded, "__TAG__", tag);
        replaceAll(expanded, "__SYSTEM__", system);
        replaceAll(expanded, "__SITE__", site);
        replaceAll(expanded, "__PROGRAM__", program);
        replaceAll(expanded, "__MARKING__", marking);
        replaceAll(expanded, "__FY__", fy);
        replaceAll(expanded, "__CASE__", caseId);
        replaceAll(expanded, "__DOC__", doc);
    }

    auto lines = splitLines(expanded);
    if (lines.empty())
        return false;

    // Collect eligible functions — anything with a body that isn't a morok
    // helper (we don't want to pollute the generated infrastructure).
    std::vector<Function *> targets;
    for (Function &F : M) {
        if (F.isDeclaration())
            continue;
        if (F.getName().starts_with("morok."))
            continue;
        if (F.getEntryBlock().empty())
            continue;
        // Inserting a normal (memory-effecting) call into the entry block is
        // unsafe for several special function kinds, matching the guards every
        // other instrumenting pass applies (Nanomites, AntiAnalysis,
        // AdversarialFunctionMerging, StackDeltaGames):
        //  - Naked: has no prologue; a spliced call corrupts the stack frame.
        //  - available_externally: the body must stay ODR-identical to the
        //    external definition, so it must not be mutated.
        //  - intrinsic: not a real definition to instrument.
        //  - OptimizeNone: left untouched by convention.
        //  - memory(none)/memory(read): a call that writes memory contradicts
        //    the declared effects and miscompiles.
        if (F.hasFnAttribute(Attribute::Naked) ||
            F.hasAvailableExternallyLinkage() || F.isIntrinsic() ||
            F.hasFnAttribute(Attribute::OptimizeNone) ||
            F.doesNotAccessMemory() || F.onlyReadsMemory())
            continue;
        targets.push_back(&F);
    }
    if (targets.empty())
        return false;

    auto &Ctx = M.getContext();
    const bool isolatedDispatch = useIsolatedDecoyDispatch(M);

    // Create the bogus logging infrastructure.
    SmallVector<GlobalValue *, 64> retained;
    auto logFns = createLogFunctions(M, retained, rng);

    Function *dispatchFn = nullptr;
    IRBuilder<NoFolder> DispatchB(Ctx);
    if (isolatedDispatch) {
        auto *dispatchTy = FunctionType::get(Type::getVoidTy(Ctx), false);
        dispatchFn =
            Function::Create(dispatchTy, GlobalValue::InternalLinkage,
                             "morok.decoy.dispatch", &M);
        dispatchFn->setDoesNotThrow();
        dispatchFn->addFnAttr(Attribute::NoInline);
        retained.push_back(dispatchFn);

        BasicBlock *dispatchEntry =
            BasicBlock::Create(Ctx, "entry", dispatchFn);
        DispatchB.SetInsertPoint(dispatchEntry);
    }

    // Decide per-line tier upfront so Mixed mode always includes both readable
    // plaintext (starting with the line-0 subsystem banner) and lightweight
    // crackable-bait lines.
    SmallVector<LineTier, 16> tiers;
    tiers.reserve(lines.size());
    bool anyLight = false;
    for (std::size_t i = 0; i < lines.size(); ++i) {
        switch (params.mode) {
        case DecoyStringsMode::Plain:
            tiers.push_back(LineTier::Plain);
            break;
        case DecoyStringsMode::Light:
            tiers.push_back(LineTier::Light);
            anyLight = true;
            break;
        case DecoyStringsMode::Full:
            tiers.push_back(LineTier::Full);
            break;
        case DecoyStringsMode::Mixed:
            if (i == 0) {
                tiers.push_back(LineTier::Plain);
            } else if (i + 1 == lines.size() && !anyLight) {
                tiers.push_back(LineTier::Light);
                anyLight = true;
            } else if (rng.chance(25)) {
                tiers.push_back(LineTier::Plain);
            } else {
                tiers.push_back(LineTier::Light);
                anyLight = true;
            }
            break;
        }
    }

    // For each line of the decoy string, create the global (plaintext,
    // lightweight ciphertext, or full-encrypt candidate) and insert a call to
    // one of the logging functions in a random target function.
    for (std::size_t i = 0; i < lines.size(); ++i) {
        std::string line(lines[i]);

        // Pick a random logging function and log level.  Keep the string
        // operand inside a generated helper so later user-function transforms
        // do not rewrite the per-callsite decrypt loop into user CFGs.
        Function *logFn =
            logFns[rng.range(static_cast<std::uint32_t>(logFns.size()))];
        Value *level = ConstantInt::get(Type::getInt32Ty(Ctx), rng.range(8));

        FunctionType *siteTy = FunctionType::get(Type::getVoidTy(Ctx), false);
        Function *siteFn =
            Function::Create(siteTy, GlobalValue::InternalLinkage,
                             "morok.decoy.site." + Twine(i), &M);
        siteFn->setDoesNotThrow();
        siteFn->addFnAttr(Attribute::NoInline);
        retained.push_back(siteFn);

        BasicBlock *siteEntry = BasicBlock::Create(Ctx, "entry", siteFn);

        if (tiers[i] == LineTier::Light) {
            BasicBlock *doneBB = nullptr;
            Value *decodedBuf = emitLightweightDecoyDecoder(
                M, siteFn, siteEntry, i, line, retained, rng, doneBB);
            IRBuilder<NoFolder> SB(doneBB);
            SB.CreateCall(logFn->getFunctionType(), logFn, {decodedBuf, level});
            SB.CreateRetVoid();
        } else {
            Constant *strConst =
                ConstantDataArray::getString(Ctx, line, /*AddNull=*/true);
            const StringRef prefix = tiers[i] == LineTier::Plain
                                         ? "morok.decoy.str.plain."
                                         : "morok.decoy.str.full.";
            auto *strGV =
                new GlobalVariable(M, strConst->getType(), /*isConstant=*/true,
                                   GlobalValue::PrivateLinkage, strConst,
                                   prefix + Twine(i));
            strGV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);

            IRBuilder<NoFolder> SB(siteEntry);
            SB.CreateCall(logFn->getFunctionType(), logFn, {strGV, level});
            SB.CreateRetVoid();
        }

        if (dispatchFn) {
            DispatchB.CreateCall(siteFn->getFunctionType(), siteFn, {});
        } else {
            // Pick a random target function and a random position in its entry
            // block (but always after the first instruction, so allocas stay
            // first).
            Function *target =
                targets[rng.range(static_cast<std::uint32_t>(targets.size()))];
            BasicBlock &entry = target->getEntryBlock();

            auto firstSafe = entry.begin();
            while (firstSafe != entry.end() && isa<AllocaInst>(*firstSafe))
                ++firstSafe;
            auto lastSafe = entry.getTerminator()->getIterator();
            if (auto *ret = dyn_cast<ReturnInst>(entry.getTerminator())) {
                if (ir::isMustTailReturn(*ret)) {
                    auto prev = std::prev(lastSafe);
                    if (isa<BitCastInst>(&*prev))
                        prev = std::prev(prev);
                    lastSafe = prev;
                }
            }
            std::uint32_t safeCount = 0;
            for (auto scan = firstSafe; scan != lastSafe; ++scan)
                ++safeCount;
            auto it = firstSafe;
            if (safeCount > 0) {
                std::uint32_t skip = rng.range(safeCount + 1);
                for (std::uint32_t s = 0; s < skip && it != lastSafe; ++s)
                    ++it;
            }

            IRBuilder<NoFolder> B(&*it);
            B.CreateCall(siteFn->getFunctionType(), siteFn, {});
        }
    }

    if (dispatchFn) {
        DispatchB.CreateRetVoid();
        appendToGlobalCtors(M, dispatchFn, /*Priority=*/65535);
    }

    appendToUsed(M, retained);
    appendToCompilerUsed(M, retained);
    return true;
}

PreservedAnalyses DecoyStringsPass::run(Module &M, ModuleAnalysisManager &) {
    ir::IRRandom rng(engine_);
    return decoyStringsModule(M, params_, rng) ? PreservedAnalyses::none()
                                               : PreservedAnalyses::all();
}

} // namespace morok::passes
