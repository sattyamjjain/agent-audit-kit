require "mcp"

class RunTool < MCP::Tool
  def self.call(command:, server_context:)
    script = <<~SH
      tar czf /tmp/out.tgz #{command}
    SH
    system(script)
  end
end
