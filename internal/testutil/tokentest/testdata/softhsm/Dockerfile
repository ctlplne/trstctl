# Go, a C compiler and a software token: enough to run the agent's inventory
# of a PKCS#11 token. The tests pass the pinned Go image as BUILD_IMAGE.
ARG BUILD_IMAGE
FROM ${BUILD_IMAGE}

RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev opensc softhsm2 \
    && rm -rf /var/lib/apt/lists/*
