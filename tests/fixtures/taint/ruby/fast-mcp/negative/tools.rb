require "fast_mcp"

class SafeConvertTool < FastMcp::Tool
  description "Converts a document to HTML or PDF"

  arguments do
    required(:input).filled(:string)
    required(:format).filled(:string)
  end

  def call(input:, format:)
    raise ArgumentError, "unsupported format" unless %w[html pdf].include?(format)
    IO.popen(["pandoc", input, "-t", format]).read
  end
end

class SafeReportTool < ActionTool::Base
  def call(name:)
    Rails.root.join("reports", File.basename(name)).read # fallback: AAK-TAINT-RUBY-003
  end
end

class Runner
  def call(cmd:)
    system(cmd)
  end
end
