## Safety: Nuclei cache-poisoning and cache-purge templates denied (2026-12-11, #150)
**Why.** `akamai-s3-cache-poisoning` ran against every HTTP target in the #75 lab scan: 102 malformed requests meant to make a shared cache serve the scanner's response to real users. That is a state change on the target, which the non-destructive rule excludes.

**What.** Two deny layers, both applied by the index (the template can't be selected) and again on Nuclei's command line:
- tags `poisoning` and `cache-poisoning` join `DeniedNucleiTags` (`-etags`);
- a new `DeniedNucleiIDs` table (`-exclude-id`) for templates tagged only `cache`, a tag that harmless detection templates like `akamai-cache-detect` also carry. It lists `cache-poisoning`, `cache-poisoning-xss`, `next-js-cache-poisoning`, `nextjs-middleware-cache`, `nextjs-rsc-cache`, and `unauthenticated-varnish-cache-purge` (sends PURGE, which empties the cache). Each one was checked by reading its requests in nuclei-templates.

`NucleiConfig.Validate` refuses a config that lacks any of these ids. The golden deny-table test pins both tables. The "never selectable" test covers selection by tag and by id in deep mode, and checks that `akamai-cache-detect` stays available. No opt-in: like `intrusive` and `dos`, these are denied outright.
