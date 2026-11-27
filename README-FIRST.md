# AEGIS M28 complete source

Use the companion Build-AEGIS-M28.sh with this original ZIP for dependency installation, controller tests, scale checks and defense ISO generation. Read M28-RELEASE.md for operating instructions and outstanding qualification work.

For manual reconstruction after unpacking the ZIP on Linux, run:

```bash
bash RECONSTRUCT-AEGIS-M28.sh "$HOME/AEGIS-M28"
cd "$HOME/AEGIS-M28/aegis-network-os"
./scripts/check-m28.sh --host
```
