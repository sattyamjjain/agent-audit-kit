require "fast_mcp"

class ConvertTool < FastMcp::Tool
  description "Converts a document"

  arguments do
    required(:input).filled(:string)
    required(:format).filled(:string)
  end

  def call(input:, format:)
    IO.popen("pandoc #{input} -t #{format}").read # expect: AAK-TAINT-RUBY-001 fallback: AAK-TAINT-RUBY-001
  end
end

class ExportTool < ApplicationTool
  description "Exports a table"

  arguments do
    required(:table).filled(:string)
  end

  def call(table:)
    ActiveRecord::Base.connection.execute("COPY #{table} TO STDOUT") # expect: AAK-TAINT-RUBY-005 fallback: AAK-TAINT-RUBY-005
  end
end

class ReportTool < ActionTool::Base
  description "Reads a saved report"

  arguments do
    required(:name).filled(:string)
  end

  def call(name:)
    Rails.root.join("reports", name).read # expect: AAK-TAINT-RUBY-003 fallback: AAK-TAINT-RUBY-003
  end
end
