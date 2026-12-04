/** Single entrypoint of the pool image; `ROLE` selects what runs (the workspace role never reaches this file). */
async function main(): Promise<void> {
  const cmd = process.argv[2];
  const role = process.env.ROLE;
  if (cmd === "healthcheck") {
    const { healthcheck } = await import("./egress");
    return healthcheck();
  }
  switch (role) {
    case "orchestrator": {
      const { runOrchestrator } = await import("./orchestrator");
      return runOrchestrator();
    }
    case "egress": {
      const { runEgress } = await import("./egress");
      return runEgress();
    }
    case "browser":
      // The browser role runs the action service directly from entrypoint.sh, never this bundle.
      console.error("ROLE=browser does not run the connector bundle");
      process.exit(64);
      break;
    default:
      console.error(`unsupported ROLE for the connector process: ${role ?? "(unset)"}`);
      process.exit(64);
  }
}

main().catch((e) => {
  console.error(JSON.stringify({ level: "error", msg: "fatal", error: e instanceof Error ? e.message : String(e) }));
  process.exit(1);
});
