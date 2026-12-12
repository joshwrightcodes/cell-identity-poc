package dashboards

import "strconv"

// spireServerReplicas is SPIRE_SERVER_REPLICAS of cells/dev-cp.env. TestSpireReplicasMatchTheCell keeps the two equal.
const spireServerReplicas = 2

func spiffeBoard() Dashboard {
	domain := queryVar("trust_domain", "Trust domain", `label_values(trust_ca_not_after_seconds{`+notSynth+`}, trust_domain)`)
	b := newBoard("spiffe.json", "poc-spiffe", "SPIFFE and SPIRE", "24h", clusterVar("Cluster"), cellVar(), domain)
	s := func(i int, title, desc, unit string, th *Thresholds, ts ...Target) {
		x, w := col(i, 6)
		b.add(stat(title, desc, x, 0, w, 4, unit, th, ts...))
	}
	attest := func(result string) string {
		return "sum(" + Born(S("cluster_jwt_attestations_total", pinCP, `result="`+result+`"`), rng) + ")"
	}
	s(0, "Attestations", "Attestations that the cluster_jwt plugin accepted in the time range.", "none", thresholds(colNeutral),
		event(instant(attest("accepted"), ""), false))
	s(1, "Refused attestations", "Attestations that the cluster_jwt plugin refused in the time range.", "none", thresholds(colGood, step{1, colWarning}),
		event(instant(attest("refused"), ""), false))
	s(2, "Agents per cell", "Unbanned agents of each cell (agentban_agents). Each SPIRE server replica reports every cell, so the panel takes the largest value. A series that stops reporting leaves the panel within a minute.", "none", thresholds(colNeutral),
		instant("max by (cell) ("+fresh(S("agentban_agents", pinCP, `cell=~"$cell"`), freshFast)+")", "{{cell}}"))
	s(3, "Intermediate CA expires", "Days until the intermediate CA expires. Warning under 14 days, critical under 7 days.", "suffix: days",
		thresholds(colCrit, step{7, colWarning}, step{14, colGood}),
		instant("(min("+fresh(S("trust_ca_not_after_seconds", clusterRe, `ca="intermediate"`, `trust_domain=~"$trust_domain"`), freshSlow)+") - time()) / 86400", ""))
	s(4, "Key checks", "Key checks of mgmtd that found no change or updated the keys, of all key checks in the time range.", "none", thresholds(colNeutral),
		instant("sum("+Born(S("mgmtd_keycheck_results_total", pinMgmt, `result=~"unchanged|keys_updated"`), rng)+")", "ok"),
		instant("sum("+Born(S("mgmtd_keycheck_results_total", pinMgmt), rng)+")", "of"))
	s(5, "Agent bans", "Agents that the ban container banned in the time range.", "none", thresholds(colGood, step{1, colWarning}),
		event(instant("sum("+Born(S("agentban_bans_total", pinCP), rng)+")", ""), false))

	refusals := barGauge("Attestation refusals by reason", "Refused attestations in the time range, by the reason of the plugin.", 0, 4, 10, 8, "none",
		event(instant("sum by (reason) ("+Born(S("cluster_jwt_attestations_total", pinCP, `result="refused"`), rng)+")", "{{reason}}"), true))
	refusals.FieldConfig.Defaults.Color = map[string]any{"mode": "fixed", "fixedColor": colWarning}
	b.add(refusals)
	b.add(coloured(timeSeries("SVIDs issued per 10 min", "X.509 SVIDs that each SPIRE server signed in each 10 minutes.", 10, 4, 14, 8, "none",
		series("sum by (k8s_cluster_name) (increase("+S("spire_server_server_ca_sign_x509_svid_total", clusterRe)+"[10m]))", "{{k8s_cluster_name}}"))))
	hints := timeSeries("unknown_kid hints per hour", "Report items that mgmtd retried because the key id was unknown, in each hour.", 0, 12, 12, 8, "none",
		event(series("sum(increase("+S("mgmtd_report_retry_unknown_kid_total", pinMgmt)+"[1h]))", "retries"), false))
	hints.FieldConfig.Defaults.Custom["fillOpacity"] = 40
	b.add(hints)
	anchors := `(max by (trust_domain, ca, sha256, source, k8s_cluster_name) (` +
		fresh(S("trust_ca_not_after_seconds", clusterRe, `trust_domain=~"$trust_domain"`, `ca!="issuing"`), freshSlow) + `) - time())` +
		` or label_replace(label_replace(label_replace(` + S("citadel_server_root_cert_expiry_timestamp", clusterRe) + ` - time(),` +
		` "trust_domain", "$1.mesh", "k8s_cluster_name", "(.+)"), "ca", "mesh root", "", ""), "source", "istiod", "", "")`
	trust := table("Trust anchors", "CA certificates that the clusters report, and the mesh roots. Expires is the time left. Pinned by is the cluster that reports the row.",
		12, 12, 12, 12, "", "", "Pinned by",
		tableColumn{Title: "Expires", Unit: "s", Expr: anchors, Labels: [][2]string{
			{"trust_domain", "Trust domain"}, {"ca", "CA"}, {"sha256", "Root"}, {"k8s_cluster_name", "Pinned by"}}},
	)
	b.add(timeSeries("Key set versions", "Counter of the key set of each class that mgmtd (mgmtd_keysets_version) and each celld (celld_keysets_version) hold.", 0, 24, 8, 8, "none",
		series("max by (class) ("+fresh(S("mgmtd_keysets_version", pinMgmt), freshFast)+")", "mgmtd {{class}}"),
		series("max by (platform_cell, class) ("+fresh(S("celld_keysets_version", cellRe), freshSlow)+")", "{{platform_cell}} {{class}}")))
	b.add(coloured(timeSeries("Roots per cell", "Distinct root certificates in the bundle of each cell (trust_ca_not_after_seconds, ca root, source bundle), counted by sha256. More than one means a root overlap.", 8, 24, 8, 8, "none",
		series("count by (k8s_cluster_name) (count by (k8s_cluster_name, sha256) ("+fresh(S("trust_ca_not_after_seconds", clusterRe, `ca="root"`, `source="bundle"`), freshSlow)+"))", "{{k8s_cluster_name}}"))))
	b.add(coloured(timeSeries("Epoch", "Epoch that mgmtd (mgmtd_epoch) and each celld (celld_epoch) hold. Only a statement of the recovery quorum raises it.", 16, 24, 8, 8, "none",
		series("max("+fresh(S("mgmtd_epoch", pinMgmt), freshFast)+")", "mgmtd"),
		series("max by (platform_cell) ("+fresh(S("celld_epoch", cellRe), freshSlow)+")", "{{platform_cell}}"))))
	b.add(setOrder(trust, "Trust domain", "CA", "Expires", "Root", "Pinned by"))
	kms := barGauge("KMS requests by outcome", "Requests that kmsd answered in the time range (kmsd_requests_total), by outcome. kmsd runs on the Mac and exports through the collector of the management cluster. The panel shows 0 while kmsd exports nothing, the same as when it answers nothing. The rule poc-kms-unhealthy covers a stopped kmsd.", 0, 32, 12, 8, "none",
		event(instant("sum by (outcome) ("+Born(S("kmsd_requests_total", pinMgmt), rng)+")", "{{outcome}}"), true))
	kms.FieldConfig.Defaults.Color = map[string]any{"mode": "fixed", "fixedColor": colNeutral}
	b.add(kms)
	b.add(stat("SPIRE servers up", "SPIRE servers of dev-cp that the collector scrapes with up equal to 1 (up). Green at "+strconv.Itoa(spireServerReplicas)+", the replica count. The panel shows 0 when the collector scrapes no server.", 0, 40, 12, 4, "none",
		thresholds(colCrit, step{1, colWarning}, step{spireServerReplicas, colGood}),
		event(instant("count("+fresh(S("up", pinCP, `job="spire-server"`), freshSlow)+" == 1)", ""), false)))
	b.add(stat("Sources over the failure limit", "Sources whose failure bucket in the cluster_jwt plugin is empty (cluster_jwt_sources_limited). The largest value of any server.", 0, 44, 12, 4, "none",
		thresholds(colGood, step{1, colWarning}),
		instant("max("+fresh(S("cluster_jwt_sources_limited", pinCP), freshSlow)+")", "")))
	b.add(timeSeries("Gate refusals by reason", "Connections that the attest gate refused (attestgate_refusals_total), in each 10 minutes, by reason.", 12, 32, 12, 8, "none",
		event(series("sum by (reason) ("+Born(S("attestgate_refusals_total", pinCP), "10m")+")", "{{reason}}"), true)))
	b.add(timeSeries("Gate connections open", "Connections that each attest gate holds open (attestgate_connections_open). At the cap of 256 a new connection waits until a slot frees.", 12, 40, 12, 8, "none",
		series("max by (instance) ("+fresh(S("attestgate_connections_open", pinCP), freshFast)+")", "{{instance}}"),
		series(constLine(fresh(S("attestgate_connections_open", pinCP), freshFast), 256), "cap")))
	return b.d
}
