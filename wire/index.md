---
title: The Wire
description: "Threat intelligence headlines from public research and news sources, refreshed every 15 minutes from a self-hosted OpenCTI instance, beside VulnCheck's Known Exploited Vulnerabilities additions. Links only, every item goes to the original publisher."
layout: page
hl_idx: wire
permalink: /wire/
thumbnail: /assets/images/cards/wire.png
position: 2.5
---

{%- comment -%} T-1160: /wire/ is the summary hub. The rows, filters and explanations live on /wire/headlines/, /wire/nkevs/ and /wire/cves/ (the same includes the old single page used). The script below sends an old /wire/#vulns-style link to its new page and row (assets/js/wire-forward.js). {%- endcomment -%}
<script src="{{ '/assets/js/wire-forward.js' | relative_url }}?v=1"></script>

{% include index-header.html accent="#58a6ff" label="The Wire" title="Threat Intelligence Headlines" desc="Threat reporting, newly exploited vulnerabilities and significant new CVEs, refreshed every 15 minutes." %}

{% include wire-prelude.html %}
{%- if wire and wire.items and wire.items != empty -%}
{%- include wire-np-rows.html -%}
{%- include wire-cve-picks.html -%}

<div class="hl-d-kpis hl-d-kpis--wire" style="--fc: 4;">
  <a class="hl-d-kpi" href="{{ '/wire/headlines/' | relative_url }}" style="--kc: #58a6ff;"><span class="hl-d-kpi__n">{{ n_headlines }}</span><span class="hl-d-kpi__cap">Headlines</span><span class="hl-d-kpi__note">last {{ wire.window_days | plus: 0 }} days</span></a>
  <a class="hl-d-kpi" href="{{ '/wire/nkevs/' | relative_url }}" style="--kc: #bc8cff;"><span class="hl-d-kpi__n">{{ n_vulns }}</span><span class="hl-d-kpi__cap">nKEVs</span><span class="hl-d-kpi__note">{% if ev_new %}VulnCheck or CISA KEV, by latest event{% else %}new to VulnCheck KEV{% endif %}</span></a>
  <a class="hl-d-kpi" href="{{ '/wire/cves/' | relative_url }}" style="--kc: #2dd4bf;"><span class="hl-d-kpi__n">{{ n_cves }}</span><span class="hl-d-kpi__cap">Significant new CVEs</span><span class="hl-d-kpi__note">not yet on a KEV list</span></a>
  <div class="hl-d-kpi" style="--kc: #7ee787;"><span class="hl-d-kpi__n hl-d-kpi__n--sm">{{ wire.generated_at | date: "%H:%M" | escape }} UTC</span><span class="hl-d-kpi__cap">Last data update</span><span class="hl-d-kpi__note">{{ wire.generated_at | date: "%-d %B %Y" | escape }}, at capture</span></div>
</div>

<div class="hl-wire__callout hl-wire__callout--h">The Wire is my running feed of threat news and newly dangerous vulnerabilities, pulled every 15 minutes from the OpenCTI instance I run myself, and every item links to its original publisher. Headlines are the day's research and reporting. nKEVs are CVEs newly known to be exploited, added to VulnCheck's or CISA's KEV catalog. CVEs are significant new flaws not yet on either list, so you can see which may be exploited next. Each page explains how its items are picked and scored.</div>

{%- comment -%} D3: the newest 10 non-digest headlines of the 24 hours before the last data update, research above news (D6: no fallback when there is none). {%- endcomment -%}
{%- assign cut_s = wire.generated_at | date: "%s" | plus: 0 | minus: 86400 -%}
{%- assign hub_pool = "" | split: "" -%}
{%- for i in wire.items -%}{%- if i.kind != "vuln" -%}{%- assign i_s = i.date | date: "%s" | plus: 0 -%}{%- if i_s >= cut_s -%}{%- assign hub_pool = hub_pool | push: i -%}{%- endif -%}{%- endif -%}{%- endfor -%}
{%- assign hub_pool = hub_pool | sort: "date" | reverse -%}
{%- assign hub_top = "" | split: "" -%}
{%- for i in hub_pool limit: 10 -%}{%- assign hub_top = hub_top | push: i -%}{%- endfor -%}

<h2 class="hl-section-header" id="hub-headlines" style="--sec:#58a6ff;"><span class="hl-section-header__bar" style="background:#58a6ff"></span>Today's headlines</h2>
<p class="hl-wire__freshness">The newest {{ hub_top.size }} from the last 24 hours, research first &middot; updated {{ wire.generated_at | date: "%-d %B %Y, %H:%M" | escape }} UTC &middot; <a href="{{ '/wire/feed.xml' | relative_url }}">Atom feed</a></p>
<div class="hl-wire" data-pagefind-ignore>
{%- assign hub_kinds = "research,news" | split: "," -%}
{%- for hk in hub_kinds -%}
{%- assign hk_n = 0 -%}{%- for i in hub_top -%}{%- if i.kind == hk -%}{%- assign hk_n = hk_n | plus: 1 -%}{%- endif -%}{%- endfor -%}
{%- if hk_n > 0 -%}
<div class="hl-wire__day">{{ hk | capitalize | escape }} &middot; {{ hk_n | plus: 0 }}</div>
{%- for i in hub_top -%}{%- if i.kind == hk -%}{%- assign day = i.date | date: "%Y-%m-%d" -%}{%- include wire-headline-row.html no_id=true -%}{%- endif -%}{%- endfor -%}
{%- endif -%}
{%- endfor -%}
</div>
<p><a class="hl-wire__more" href="{{ '/wire/headlines/' | relative_url }}">See all {{ n_headlines }} headlines &rarr;</a></p>

<h2 class="hl-section-header" id="hub-nkevs" style="--sec:#bc8cff;"><span class="hl-section-header__bar" style="background:#bc8cff"></span>New known-exploited vulnerabilities</h2>
{%- include wire-nkev-strip.html base="/wire/nkevs/" id="hub-nkev-priority" -%}
<p><a class="hl-wire__more" href="{{ '/wire/nkevs/' | relative_url }}">See all {{ n_vulns }} nKEVs &rarr;</a></p>

<h2 class="hl-section-header" id="hub-cves" style="--sec:#2dd4bf;"><span class="hl-section-header__bar" style="background:#2dd4bf"></span>Significant new CVEs</h2>
{%- include wire-cve-strip.html full=true base="/wire/cves/" id="hub-cve-picks" -%}
<p><a class="hl-wire__more" href="{{ '/wire/cves/' | relative_url }}">See all {{ n_cves }} CVEs &rarr;</a></p>

{%- else -%}

<p class="hl-wire__freshness">The Wire is not currently available. The feed is regenerated every 15 minutes; if this persists, the generator needs attention. The <a href="{{ '/wire/feed.xml' | relative_url }}">Atom feed</a> carries the same headlines and is empty while this is the case.</p>

{%- endif %}

{% include support-cta.html %}
