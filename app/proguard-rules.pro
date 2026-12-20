# Release minification is intentionally disabled (see app/build.gradle.kts
# and README): enum names persisted in SharedPreferences are read back via
# valueOf() across updates, so obfuscation needs keep-rules + on-device
# testing first. When enabling minify, add at minimum:
#   -keep enum com.projectghostshield.app.Profile { *; }
#   -keep enum com.projectghostshield.app.Category { *; }
#   -keep enum com.projectghostshield.app.Upstream { *; }
#   -keep enum com.projectghostshield.app.intel.UpdateMode { *; }
