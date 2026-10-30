---
layout: default
title: "Projects"
permalink: /projects/
---

# Projects

<div class="projects-grid">
{% assign sorted_projects = site.projects | sort: "order" %}
{% for p in sorted_projects %}
  <a class="project-card" href="{{ p.url }}">
    <h3>{{ p.title }}</h3>
    <p>{{ p.description }}</p>
  </a>
{% endfor %}
</div>

