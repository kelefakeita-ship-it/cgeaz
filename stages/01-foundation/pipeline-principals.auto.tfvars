# Object IDs of the pipeline's own identities. K1 (kql-fafo-after-hours-admin) excludes
# them, so the after-hours alert reports people, not automation.
#
# Committed (not set via TF_VAR_) so the CI plan and the local plan see the same value:
# otherwise every CI plan of this stage shows a diff and never reaches "No changes".
# These are identifiers, not credentials: an object ID grants nothing by itself.
# Update after a rebuild: stage 03 output collector_principal_id, stage 04 output
# reporter_principal_id, and the "CI object ID" printed by labs/06-loop/arm-your-fork.sh.
pipeline_principal_ids = [
  "b160ebfb-27e1-49bc-98b4-5e511c15eb1b", # collector (func-grc-collectors, stage 03)
  "eacf17d3-6970-4201-aa20-179a30095e2a", # reporter (func-grc-reporting, stage 04)
  "556110e2-2513-476a-aece-05b3f1766cb3", # CI (OIDC app github-cgeaz-<owner>)
]
