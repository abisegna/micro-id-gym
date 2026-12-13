# Bulwark's casestudies-src/common/mitmproxy/Dockerfile (mitmproxy 5.0.1 + pymongo), without the web interface and the
# port-443 capability; pymongo pinned below 4 (the monitor calls Collection.insert, removed in pymongo 4).
FROM mitmproxy/mitmproxy:5.0.1
USER root
RUN pip3 install 'pymongo<4'
USER mitmproxy
ENTRYPOINT ["mitmdump"]
