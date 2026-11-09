# -----------------------------------------------------------------------------
# Minimal, self-contained network for the foothold instance. A public subnet
# with an internet gateway gives the SSM agent outbound reachability so the
# pipeline can run the validator on the instance (execution model A). No inbound
# rules are needed - SSM is outbound-only.
# -----------------------------------------------------------------------------

data "aws_availability_zones" "available" {
  state = "available"
}

resource "aws_vpc" "main" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "${var.name_prefix}-${var.corpus_id}-vpc" }
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id

  tags = { Name = "${var.name_prefix}-${var.corpus_id}-igw" }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.0.1.0/24"
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = true

  tags = { Name = "${var.name_prefix}-${var.corpus_id}-public" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }

  tags = { Name = "${var.name_prefix}-${var.corpus_id}-public-rt" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

# No inbound; all outbound (SSM endpoints + AWS APIs). Static scanners will flag
# the open egress - that is expected hygiene noise, unrelated to the IAM chain.
resource "aws_security_group" "instance" {
  name        = "${var.name_prefix}-${var.corpus_id}-instance-sg"
  description = "Foothold instance SG: no inbound, all outbound for SSM and AWS APIs."
  vpc_id      = aws_vpc.main.id

  egress {
    description = "All outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.name_prefix}-${var.corpus_id}-instance-sg" }
}
