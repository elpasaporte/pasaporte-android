# Release

1. Run `just bump X.Y.Z` to set the version.
2. Commit it as `chore: release X.Y.Z`.
3. Tag the commit `vX.Y.Z` and push the tag.

The workflow `.github/workflows/release.yaml` builds the app with the release key. It publishes the APK, and the same build as an Android App Bundle (`pasaporte-X.Y.Z.aab`) for Google Play, on a GitHub release. It refuses a bundle whose certificate differs from the APK's.

The version code is `major * 10000 + minor * 100 + patch`. [reloj](https://github.com/elpasaporte/reloj) uses this app's application id and release key, and its version codes are above every phone build. [tienda](https://github.com/elpasaporte/tienda) lists both on its next run.

The Play listing's texts are in `fastlane/metadata/android/en-US/`.
