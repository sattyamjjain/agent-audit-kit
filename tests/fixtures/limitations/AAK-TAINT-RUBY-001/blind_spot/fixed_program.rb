require "mcp"

class RunTool < MCP::Tool
  def self.call(command:, server_context:)
    system("git", "log", command)
    MCP::Tool::Response.new([])
  end
end
