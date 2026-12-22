// Variant whose import fails, exercising the V1 registration catch:
// enforcement hooks still apply, custom tools stay unregistered.

throw new Error("fake plugin module failed to load");
