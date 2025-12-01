# ---- 构建阶段 ----
FROM golang:1.21-alpine AS builder

WORKDIR /src

# 1. 预先复制 go.mod 以利用 Docker 层缓存
COPY go_app/go.mod ./

# 2. 运行 go mod tidy, 自动下载依赖并创建/更新 go.sum 文件
RUN go mod tidy

# 3. 复制剩余的源代码
COPY go_app/ ./

# 4. 编译 Go 应用，生成静态链接的二进制文件
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /app/authenticator main.go

# ---- 最终运行阶段 ----
FROM alpine:3.18

# 安装所有必需的依赖
RUN apk add --no-cache \
    s6-overlay \
    haproxy \
    nginx \
    socat \
    apache2-utils

# 从构建阶段复制 Go 应用
COPY --from=builder /app/authenticator /usr/local/bin/authenticator

# 复制配置文件
COPY haproxy/haproxy.cfg /etc/haproxy/haproxy.cfg
COPY nginx/nginx.conf.template /etc/nginx/nginx.conf.template

# 将 s6-overlay 的脚本复制到 S6 期望的正确目录
COPY s6-overlay/cont-init.d/ /etc/cont-init.d/
COPY s6-overlay/s6-services/ /etc/services.d/

# 创建 HAProxy 运行和状态目录
RUN mkdir -p /var/run/haproxy /var/lib/haproxy

# 关键修正：在构建时就创建 whitelist.map 文件并设置好权限
# 这可以防止 HAProxy 启动时因文件不存在而失败
RUN touch /etc/haproxy/whitelist.map \
    && chown -R nobody:nogroup /var/run/haproxy /var/lib/haproxy /etc/haproxy/whitelist.map

# 确保所有脚本都是可执行的
RUN chmod +x /etc/cont-init.d/* /etc/services.d/*/run

# 暴露端口
EXPOSE 443 8080

# 使用 S6-overlay 作为入口点
ENTRYPOINT ["/init"]
