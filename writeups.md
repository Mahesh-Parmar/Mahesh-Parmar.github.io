---
layout: page
title: Write-ups
permalink: /writeups/
---

# Technical write-ups

Browse practical notes, CTF walkthroughs, vulnerability research, and security engineering articles.

{% assign posts = site.posts %}
{% for post in posts %}
  <article class="post-preview">
    <p class="post-meta">{{ post.date | date: "%d %b %Y" }} · {{ post.categories | join: " / " }}</p>
    <h2><a href="{{ post.url | relative_url }}">{{ post.title }}</a></h2>
    {% if post.description %}<p>{{ post.description }}</p>{% else %}<p>{{ post.excerpt | strip_html | truncate: 190 }}</p>{% endif %}
    <a class="read-more" href="{{ post.url | relative_url }}">Read article →</a>
  </article>
{% endfor %}
{% unless posts.size > 0 %}
<p>No articles published yet. Add a Markdown file to <code>_posts/</code> to publish your first write-up.</p>
{% endunless %}
