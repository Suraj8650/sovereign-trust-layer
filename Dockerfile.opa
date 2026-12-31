FROM openpolicyagent/opa:1.0.0

COPY trust.rego /policies/trust.rego

EXPOSE 8181

CMD ["run", "--server", "--addr=0.0.0.0:8181", "/policies"]
