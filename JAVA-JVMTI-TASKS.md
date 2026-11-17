# Java JVMTI provenance and policy task list

Status checked 17 November 2026. This is the task list for the current
`jvmti-scope-allocation` worktree. A compile or verifier pass is not a runtime
or policy acceptance pass.

| Item | Status | Completion evidence |
| --- | --- | --- |
| Lab access | Done | Lab SSH tunnels restored; all three `javatesting` nodes Ready. |
| Exact JDK layout for the lab JVM | Done | Temurin 21.0.13+9 debug image checksum and libjvm BuildID verified; parser, stream, class and pool offsets derived. |
| JVMTI class identity and lifecycle | In progress | Agent records the class generation and ClassPrepare identity; end-to-end provenance join remains unproved. |
| Native source evidence | Partial | The current transformed-output source object compiled on the dedicated build VM and loaded 29 programs with 49 maps on the standard lab kernel. No hooks were attached; live JVM proof remains untested. |
| JDK module source evidence | To do | The current producer handles Java file/JAR reads, not the `lib/modules` image and CDS routes. A prior lab request had an unproven JDK `Filter$Chain` frame and was denied. Verify the actual read-only backing and class definition before promoting such frames; names and loaders do not grant trust. |
| Complete source-to-class proof | In progress | Factory, parser, dictionary and our agent's transformed-output joins are drafted with exact layout and fail-closed checks. Both BPF objects compile; the producer passed a verifier-only load. The policy consumer needs Tetragon's normal LSM loader, and live proof publication remains untested. |
| Automatic JVM hook attachment | To do | Attach only the matching, version-checked native hooks for a new JVM in its pod, with no image or deployment changes. Prove callbacks in a live lab JVM. |
| Trust map and policy decisions | To do | Use the resulting class trust in the existing file, network and exec kernel hooks; automatic lower-trust rules require no class names. Apply the configured missing-evidence response. |
| Lab policy acceptance | To do | On a normal app image, show read-only-origin code allowed, lower-trust code denied for configured actions, Pod-attributed events and clean unload/recovery. Keep the existing demo intact. |
| Wider feature goal | Later | Independent named method input/effect rules, CVE demonstrations and class replacement on the JVMTI model. Track these separately from the current provenance acceptance gate. |

Current next action: implement and verify the complete source-to-class proof,
then attach it to one new lab JVM. The full capability gate remains closed.
