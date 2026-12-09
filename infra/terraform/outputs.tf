output "service_url" {
  description = "Public HTTPS endpoint of the DriftGuard API."
  value       = "https://${aws_lb.main.dns_name}"
}

output "alb_dns_name" {
  description = "Load balancer DNS name to point the certificate hostname at."
  value       = aws_lb.main.dns_name
}

output "ecr_repository_url" {
  description = "Where CI pushes the container image."
  value       = aws_ecr_repository.main.repository_url
}

output "ecs_cluster_name" {
  description = "Cluster that runs the service."
  value       = aws_ecs_cluster.main.name
}

output "ecs_service_name" {
  description = "ECS service holding the DriftGuard tasks."
  value       = aws_ecs_service.main.name
}

output "cloudwatch_log_group" {
  description = "Log group for the service."
  value       = aws_cloudwatch_log_group.service.name
}

output "task_role_arn" {
  description = "Task role assumed by the container."
  value       = aws_iam_role.tasks.arn
}
