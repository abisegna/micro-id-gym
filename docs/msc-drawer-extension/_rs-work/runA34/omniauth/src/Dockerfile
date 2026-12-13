FROM ruby:2.4
ARG GEMFILE
WORKDIR /app
COPY ${GEMFILE} /app/Gemfile
RUN bundle install
COPY app_omni.rb /app/app.rb
CMD ["bundle","exec","ruby","/app/app.rb"]
