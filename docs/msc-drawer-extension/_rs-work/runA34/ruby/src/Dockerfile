FROM ruby:3.3-slim
ARG RSVER
RUN gem install webrick -v 1.9.1 --no-document && gem install ruby-saml -v ${RSVER} --no-document
WORKDIR /app
COPY app.rb /app/app.rb
CMD ["ruby","/app/app.rb"]
