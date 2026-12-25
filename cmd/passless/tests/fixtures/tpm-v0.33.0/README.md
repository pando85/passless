# TPM store of v0.33.0

Files that released versions wrote on one swtpm, to test that they stay readable:

- `tpm2-00.permall`: state of the swtpm, started with `--profile name=null` for older libtpms.
- `example.com/aabb.tpm`, `pin_state.json.tpm`: written by v0.33.0.
- `example.com/ccdd.tpm`: written by v0.13.0, the last version that encrypted without AAD.

The keys in them are test values.
