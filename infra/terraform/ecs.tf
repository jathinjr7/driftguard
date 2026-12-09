# ---------------------------------------------------------------------------
# ECS Fargate - two tasks across two AZs behind the ALB, autoscaled on CPU.
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "service" {
  name              = "/${local.name_prefix}/service"
  retention_in_days = var.log_retention_days

  tags = { Name = "${local.name_prefix}-logs" }
}

resource "aws_ecs_cluster" "main" {
  name = local.name_prefix

  setting {
    name  = "containerInsights"
    value = "enabled"
  }

  tags = { Name = "${local.name_prefix}-cluster" }
}

resource "aws_ecs_task_definition" "main" {
  family                   = local.name_prefix
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.cpu
  memory                   = var.memory
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.tasks.arn

  container_definitions = jsonencode([
    {
      name      = "driftguard"
      image     = var.container_image
      essential = true

      portMappings = [
        {
          containerPort = var.container_port
          hostPort      = var.container_port
          protocol      = "tcp"
        }
      ]

      environment = [
        { name = "DRIFTGUARD_CORS_ORIGINS", value = var.cors_origins },
      ]

      secrets = concat(
        var.github_webhook_secret == "" ? [] : [
          { name = "GITHUB_WEBHOOK_SECRET", valueFrom = aws_secretsmanager_secret.webhook[0].arn }
        ],
        var.openai_api_key == "" ? [] : [
          { name = "OPENAI_API_KEY", valueFrom = aws_secretsmanager_secret.openai[0].arn }
        ],
      )

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.service.name
          "awslogs-region"        = var.aws_region
          "awslogs-stream-prefix" = "driftguard"
        }
      }

      healthCheck = {
        command     = ["CMD-SHELL", "python -c \"import urllib.request; urllib.request.urlopen('http://127.0.0.1:${var.container_port}/health', timeout=2)\""]
        interval    = 15
        timeout     = 3
        retries     = 3
        startPeriod = 10
      }
    }
  ])

  tags = { Name = "${local.name_prefix}-task" }
}

resource "aws_ecs_service" "main" {
  name            = local.name_prefix
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.main.arn
  desired_count   = var.desired_count
  launch_type     = "FARGATE"

  network_configuration {
    subnets          = [for subnet in aws_subnet.public : subnet.id]
    security_groups  = [aws_security_group.tasks.id]
    assign_public_ip = true
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.main.arn
    container_name   = "driftguard"
    container_port   = var.container_port
  }

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200

  enable_execute_command = false

  tags = { Name = "${local.name_prefix}-service" }
}

resource "aws_appautoscaling_target" "service" {
  max_capacity       = 6
  min_capacity       = var.desired_count
  resource_id        = "service/${aws_ecs_cluster.main.name}/${aws_ecs_service.main.name}"
  scalable_dimension = "ecs:service:DesiredCount"
  service_namespace  = "ecs"
}

resource "aws_appautoscaling_policy" "cpu" {
  name               = "${local.name_prefix}-cpu"
  policy_type        = "TargetTrackingScaling"
  resource_id        = aws_appautoscaling_target.service.resource_id
  scalable_dimension = aws_appautoscaling_target.service.scalable_dimension
  service_namespace  = aws_appautoscaling_target.service.service_namespace

  target_tracking_scaling_policy_configuration {
    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageCPUUtilization"
    }
    target_value = 60.0
  }
}

# ---------------------------------------------------------------------------
# Task execution role - pull the image and write to CloudWatch Logs only.
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "execution_assume" {
  statement {
    sid     = "ECSAssume"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "execution" {
  name               = "${local.name_prefix}-execution"
  assume_role_policy = data.aws_iam_policy_document.execution_assume.json

  tags = { Name = "${local.name_prefix}-execution" }
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

data "aws_iam_policy_document" "execution_secrets" {
  count = (var.github_webhook_secret == "" && var.openai_api_key == "") ? 0 : 1

  statement {
    sid = "ReadOwnSecrets"
    actions = [
      "secretsmanager:GetSecretValue",
      "secretsmanager:DescribeSecret",
    ]
    resources = compact([
      try(aws_secretsmanager_secret.webhook[0].arn, ""),
      try(aws_secretsmanager_secret.openai[0].arn, ""),
    ])
  }
}

resource "aws_iam_role_policy" "execution_secrets" {
  count = (var.github_webhook_secret == "" && var.openai_api_key == "") ? 0 : 1

  name   = "${local.name_prefix}-read-secrets"
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.execution_secrets[0].json
}

# ---------------------------------------------------------------------------
# Secrets - created only when the matching variable is set.
# ---------------------------------------------------------------------------
resource "aws_secretsmanager_secret" "webhook" {
  count                   = var.github_webhook_secret == "" ? 0 : 1
  name                    = "${local.name_prefix}/github-webhook"
  recovery_window_in_days = 7

  tags = { Name = "${local.name_prefix}-webhook-secret" }
}

resource "aws_secretsmanager_secret_version" "webhook" {
  count         = var.github_webhook_secret == "" ? 0 : 1
  secret_id     = aws_secretsmanager_secret.webhook[0].id
  secret_string = var.github_webhook_secret
}

resource "aws_secretsmanager_secret" "openai" {
  count                   = var.openai_api_key == "" ? 0 : 1
  name                    = "${local.name_prefix}/openai"
  recovery_window_in_days = 7

  tags = { Name = "${local.name_prefix}-openai-secret" }
}

resource "aws_secretsmanager_secret_version" "openai" {
  count         = var.openai_api_key == "" ? 0 : 1
  secret_id     = aws_secretsmanager_secret.openai[0].id
  secret_string = var.openai_api_key
}
