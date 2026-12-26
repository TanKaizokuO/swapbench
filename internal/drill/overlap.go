package drill

// Overlap is the policy of the middle step: the old and the new hybrid group are
// both allowed.
const Overlap = "overlap"

// overlapStages is a rollout through an overlap. Every side gets the overlap
// before any side gets the new policy. As in Stages, the two "first" stages of a
// step are alternative orders.
//
// The cost: the group to be withdrawn stays usable until the overlap ends.
func overlapStages() []Stage {
	return []Stage{
		{"before", Old, Old},
		{"overlap-servers-first", Overlap, Old},
		{"overlap-clients-first", Old, Overlap},
		{"overlap", Overlap, Overlap},
		{"new-servers-first", New, Overlap},
		{"new-clients-first", Overlap, New},
		{"after", New, New},
	}
}
