### Changed: a release tag creates its GitHub Release

- The image workflow now creates the GitHub Release for a `vX.Y.Z` tag after the release images are pushed and signed. It is skipped when the release exists, takes its notes from the `changelog.d` fragments the tag adds, and is marked latest only for the highest version. Releases no longer need to be created by hand, and the OpenCTEM release feed sees every new version.
