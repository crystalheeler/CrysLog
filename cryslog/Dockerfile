FROM alpine:3.20
RUN apk add --no-cache syslog-ng tzdata python3
COPY run.sh /run.sh
COPY app/ /app/
RUN chmod +x /run.sh
CMD ["/run.sh"]
