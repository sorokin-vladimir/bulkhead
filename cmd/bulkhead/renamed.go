package main

// moveGuide says how to move to cippus. The address has to outlive this
// repository's name: GitHub redirects it after the rename.
const moveGuide = repo + "/blob/main/docs/from-bulkhead.md"

// renamed tells the person that the project goes on under another name. It
// must not reach the agent, which could take it for a task.
const renamed = "bulkhead becomes cippus, this is its last version. Moving: " + moveGuide
