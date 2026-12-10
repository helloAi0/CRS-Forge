enum class OperationCategory {
    CODE_REVIEW,
    STATIC_ANALYSIS,
    DEPENDENCY_AUDIT,
    SAFE_VALIDATION_TEST,
    PATCH_GENERATION,
    REGRESSION_TEST,
    PATCH_APPLY  // Phase 10: Tier-2+ human-confirmed workspace mutation
};