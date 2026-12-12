FROM ruby:3.2.2-bullseye

RUN apt-get update && apt-get install --no-install-recommends -y python3-pip shellcheck \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY Gemfile Gemfile.lock .pre-commit-config.yaml ./

# Preserve the upstream mruby development image's dependency selection.
# hadolint ignore=DL3013
RUN bundle install && pip3 install --no-cache-dir pre-commit && git init . && pre-commit install-hooks

COPY . .
