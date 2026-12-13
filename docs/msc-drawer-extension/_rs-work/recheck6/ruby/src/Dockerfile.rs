FROM ruby:3.3-slim
RUN apt-get update && apt-get install -y --no-install-recommends build-essential libxml2-dev pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /app
ARG GEMFILE=Gemfile.rs17
COPY $GEMFILE /app/Gemfile
RUN bundle install
COPY app.rb /app/app.rb
CMD ["bundle","exec","ruby","/app/app.rb"]
