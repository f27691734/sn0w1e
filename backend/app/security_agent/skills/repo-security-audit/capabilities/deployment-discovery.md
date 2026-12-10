# Deployment Discovery

## Objective

识别部署和运行环境的安全边界线索。

## Inspect

- Dockerfile
- Docker Compose
- Kubernetes
- Helm
- Nginx
- API Gateway configuration
- Environment variable declarations
- Service listener configuration
- TLS configuration
- Database configuration
- Message Broker configuration

## Focus

- Root execution
- Privileged container
- Host networking
- HostPath
- Public management ports
- Debug endpoints
- Metrics exposure
- Insecure protocol configuration

## Output

记录配置来源、文件路径和行号。

不执行任何部署配置。
