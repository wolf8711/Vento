package org.vento.xraylab;

/** One acceptance rule for explicit imports and periodic refreshes.
 * A partial replacement never overwrites a previously accepted catalog.
 * This class has no network or disk side effects. */
final class TestRefreshPolicy {
    private TestRefreshPolicy(){}
    static boolean hasDisplayableRows(TestProfiles.Result parsed){
        return !parsed.profiles.isEmpty()||parsed.containsNamedRows();
    }
    static boolean losesCatalog(TestProfiles.Result parsed,String providerFormat,TestSubscriptions.Group old){
        return old!=null&&(parsed.losesLogicalRows(old.result)
            ||((parsed.skipped>0||parsed.capped||!providerFormat.equals(old.format))
               &&parsed.selectableInventory()<old.result.selectableInventory()));
    }
    // A scheduled replacement has stricter eligibility than a first import:
    // existing named unsupported rows remain visible but cannot replace a working
    // list with an empty/unsupported-only response or a capped payload.
    static boolean acceptsScheduled(TestProfiles.Result parsed,String format,TestSubscriptions.Group old){
        return old!=null&&old.autoRefresh&&!old.url.isEmpty()&&!parsed.capped&&parsed.selectableInventory()>0
            &&old.format.equals(format)&&!losesCatalog(parsed,format,old)
            // A syntactically valid shortened prefix is indistinguishable from
            // an intentional removal. Only explicit manual refresh can accept
            // this reduction; scheduled refresh should retain the old catalog.
            &&parsed.rows.size()>=old.result.rows.size()
            &&parsed.selectableInventory()>=old.result.selectableInventory();
    }
    static TestSubscriptions.Group scheduledReplacement(TestProfiles.Result parsed,String format,
            TestSubscriptions.ProviderInfo provider,TestSubscriptions.Group old){
        if(!acceptsScheduled(parsed,format,old))throw new IllegalArgumentException("Incomplete refresh");
        return new TestSubscriptions.Group(old.name,old.url,parsed.preserveChoices(old.result),format,provider).withSort(old.localSort).withRefreshSettings(old.autoRefresh,old.refreshMinimumMs).withPingMethod(old.sourcePingMethod);
    }
}
