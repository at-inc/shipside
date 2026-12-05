Compiled-in trusted roots, one per channel (DESIGN D9): `root-<channel>.json` holds the canonical
payload bytes of that channel's root metadata, as produced by the root ceremony. The app refuses
to review a release whose channel has no root here. None is committed yet: the production and
staging roots are added after their ceremonies. DEBUG builds can use the DEV root for channel
`dev` (ios/TestData/DevData) when Dev mode is on.
