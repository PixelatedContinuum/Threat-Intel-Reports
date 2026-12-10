---
title: "The Wire: Significant new CVEs"
description: "Significant new CVEs not yet on a KEV list, with the daily Priority picks and the signals behind each."
layout: page
hl_idx: wire
permalink: /wire/cves/
---

{% include index-header.html accent="#2dd4bf" label="The Wire" title="Significant new CVEs" desc="New CVEs that look likely to be exploited, not yet on a KEV list." %}

{% include wire-prelude.html %}
{%- if wire and wire.items and wire.items != empty -%}

{% include wire-kpis.html cur="c" %}

<script>document.documentElement.classList.add('hl-wire-js');</script>
<div class="hl-wtabs hl-wtabs--pages">

{% include wire-sec-cves.html %}
</div>

<script defer src="{{ '/assets/js/listing-filter.js' | relative_url }}?v=19"></script>
<script defer src="{{ '/assets/js/wire-chips.js' | relative_url }}?v=7"></script>
<script defer src="{{ '/assets/js/wire-details.js' | relative_url }}?v=11"></script>

{%- else -%}

<p class="hl-wire__freshness">The Wire is not currently available. The feed is regenerated every 15 minutes; if this persists, the generator needs attention. The <a href="{{ '/wire/feed.xml' | relative_url }}">Atom feed</a> carries the same headlines and is empty while this is the case.</p>

{%- endif %}

{% include support-cta.html %}
