"""Add assessment_checkpoints and memory_entries tables for durable recovery & memory.

Revision ID: 20261230_0002
Revises: 20261230_0001
Create Date: 2026-12-30
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261230_0002"
down_revision = "20261230_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "assessment_checkpoints",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "assessment_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("assessments.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("step", sa.Integer(), nullable=False),
        sa.Column("node_name", sa.String(length=128), nullable=False),
        sa.Column("state_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_checkpoints_assessment_step",
        "assessment_checkpoints",
        ["assessment_id", "step"],
    )

    op.create_table(
        "memory_entries",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("tier", sa.String(length=32), nullable=False),
        sa.Column("key", sa.String(length=256), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("verified", sa.Boolean(), nullable=False),
        sa.Column("provenance_ref", sa.String(length=256), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_memory_tier_hash",
        "memory_entries",
        ["tier", "content_hash"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index("ix_memory_tier_hash", table_name="memory_entries")
    op.drop_table("memory_entries")
    op.drop_index("ix_checkpoints_assessment_step", table_name="assessment_checkpoints")
    op.drop_table("assessment_checkpoints")
