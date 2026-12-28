package vault

// OwnContactUsed is side s's connection's share of content, as measured
// (its quarter's measure, outside the audit's own account).
func (o *OutcomePair) OwnContactUsed(s int) int {
	m := o.f.m(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.acctContact(o.f.id[s])
}
