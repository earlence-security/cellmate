// GitLab's base work item types have the same IDs on every instance
// (WorkItems::Type::BASE_TYPES); workItemCreate names one by its global ID,
// e.g. "gid://gitlab/WorkItems::Type/1" for an issue.
const TYPE_IDS = {
    "Issue": 1, "Incident": 2, "Test Case": 3, "Requirement": 4, "Task": 5,
    "Objective": 6, "Key Result": 7, "Epic": 8, "Ticket": 9,
};

export default function restrictWorkItemType(params, input) {
    const { allowedTypes } = params;
    const { workItemTypeId } = input;
    if (!Array.isArray(allowedTypes) || typeof workItemTypeId !== "string") {
        return false;
    }
    const m = /^gid:\/\/gitlab\/WorkItems::Type\/(\d+)$/.exec(workItemTypeId);
    if (!m) {
        return false;
    }
    return allowedTypes.some(type => TYPE_IDS[type] === Number(m[1]));
}
