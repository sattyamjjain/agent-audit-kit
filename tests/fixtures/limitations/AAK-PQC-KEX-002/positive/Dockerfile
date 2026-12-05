FROM gcr.io/distroless/static-debian12
COPY server /server
ENV GODEBUG=tlsmlkem=0
ENTRYPOINT ["/server"]
