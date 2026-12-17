-- Desfaz 0003. Aprovações, achados e recusas de mesclagem somem: o migrate faz
-- o backup .bak antes. Mesclagens já feitas (devices.merged_into) ficam.
DROP TABLE findings;
DROP TABLE merge_rejects;
DROP TABLE device_approvals;
DROP TABLE baselines;
