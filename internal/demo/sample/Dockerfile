FROM ubuntu:22.04
ENV API_SECRET=supersecretvalue
ARG DB_PASSWORD=hunter2
RUN curl https://example.com/install.sh | bash
RUN chmod 777 /opt/app
USER root
EXPOSE 8080
CMD ["/opt/app"]
