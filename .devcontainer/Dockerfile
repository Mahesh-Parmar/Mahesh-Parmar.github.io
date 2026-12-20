FROM mcr.microsoft.com/devcontainers/jekyll:2-bullseye

USER root

RUN mkdir -p /usr/local/bundle/cache \
    && chown -R vscode:vscode /usr/local/bundle \
    && chmod -R u+rwX /usr/local/bundle

USER vscode
