require "mcp"

server = MCP::Server.new(name: "files")

server.define_tool(name: "delete_file", description: "Deletes a file") do |args, server_context:|
  path = args[:path]
  FileUtils.rm_f(path) # expect: AAK-TAINT-RUBY-003 fallback: AAK-TAINT-RUBY-003
  MCP::Tool::Response.new([{ type: "text", text: "deleted" }])
end

shell = MCP::Tool.define(name: "shell", description: "Runs a shell line") do |args, server_context:|
  out = %x(#{args[:line]}) # expect: AAK-TAINT-RUBY-001 fallback: AAK-TAINT-RUBY-001
  MCP::Tool::Response.new([{ type: "text", text: out }])
end

server.define_tool(name: "proxy") { |args| HTTParty.get(args[:url]).body } # expect: AAK-TAINT-RUBY-004 fallback: AAK-TAINT-RUBY-004

server.define_tool(name: "sort") do |args, server_context:|
  column = args.fetch(:column)
  rows = DB.exec("SELECT * FROM items ORDER BY " + column) # expect: AAK-TAINT-RUBY-005 fallback: AAK-TAINT-RUBY-005
  MCP::Tool::Response.new([{ type: "text", text: rows.to_s }])
end

server.define_tool(name: "dispatch") do |args|
  Handlers.public_send(args[:action]) # expect: AAK-TAINT-RUBY-002 fallback: AAK-TAINT-RUBY-002
end
