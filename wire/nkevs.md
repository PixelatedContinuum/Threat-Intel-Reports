---
title: "The Wire: nKEVs"
description: "CVEs newly added to VulnCheck's or CISA's Known Exploited Vulnerabilities catalog, with the Priority picks, EPSS, public rules and exploit references."
layout: page
hl_idx: wire
permalink: /wire/nkevs/
---

{% include index-header.html accent="#bc8cff" label="The Wire" title="nKEVs" desc="Newly exploited vulnerabilities: CVEs added to VulnCheck's or CISA's KEV catalog." %}

{% include wire-prelude.html %}
{%- if wire and wire.items and wire.items != empty -%}

{% include wire-kpis.html cur="v" %}

<script>document.documentElement.classList.add('hl-wire-js');</script>
<div class="hl-wtabs hl-wtabs--pages">

{% include wire-sec-nkevs.html %}
</div>

<script defer src="{{ '/assets/js/listing-filter.js' | relative_url }}?v=19"></script>
<script defer src="{{ '/assets/js/wire-chips.js' | relative_url }}?v=7"></script>
<script defer src="{{ '/assets/js/wire-details.js' | relative_url }}?v=11"></script>

{%- else -%}

<p class="hl-wire__freshness">The Wire is not currently available. The feed is regenerated every 15 minutes; if this persists, the generator needs attention. The <a href="{{ '/wire/feed.xml' | relative_url }}">Atom feed</a> carries the same headlines and is empty while this is the case.</p>

{%- endif %}

{% include support-cta.html %}
