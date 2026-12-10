---
title: "The Wire: Headlines"
description: "Threat intelligence headlines from public research and news sources, refreshed every 15 minutes. Links only, every item goes to the original publisher."
layout: page
hl_idx: wire
permalink: /wire/headlines/
---

{% include index-header.html accent="#58a6ff" label="The Wire" title="Headlines" desc="Threat reporting from public research and news sources, refreshed every 15 minutes." %}

{% include wire-prelude.html %}
{%- if wire and wire.items and wire.items != empty -%}

{% include wire-kpis.html cur="h" %}

<div class="hl-wtabs hl-wtabs--pages">

{% include wire-sec-headlines.html %}
</div>

<script defer src="{{ '/assets/js/listing-filter.js' | relative_url }}?v=19"></script>
<script defer src="{{ '/assets/js/wire-chips.js' | relative_url }}?v=8"></script>
<script defer src="{{ '/assets/js/wire-details.js' | relative_url }}?v=11"></script>

{%- else -%}

<p class="hl-wire__freshness">The Wire is not currently available. The feed is regenerated every 15 minutes; if this persists, the generator needs attention. The <a href="{{ '/wire/feed.xml' | relative_url }}">Atom feed</a> carries the same headlines and is empty while this is the case.</p>

{%- endif %}

{% include support-cta.html %}
