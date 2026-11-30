# crypto-bench Ruby build image: ruby 3.3 + libsodium (for rbnacl) + pinned gems
FROM ruby:3.3
RUN apt-get update && apt-get install -y --no-install-recommends libsodium23 && rm -rf /var/lib/apt/lists/* \
 && gem install --no-document rbnacl -v 7.1.2 && gem install --no-document jwt -v 3.3.0 && gem install --no-document bcrypt -v 3.1.22
