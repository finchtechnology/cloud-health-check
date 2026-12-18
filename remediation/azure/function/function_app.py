"""Azure Functions entry point (Python v2 model): one Event Grid trigger that hands each event to
remediate.handle. Logic and tests live in remediate.py."""

import json
import logging

import azure.functions as func

import remediate

app = func.FunctionApp()


@app.function_name(name="remediate")
@app.event_grid_trigger(arg_name="event")
def remediate_event(event: func.EventGridEvent) -> None:
    result = remediate.handle(
        {
            "id": event.id,
            "subject": event.subject,
            "eventType": event.event_type,
            "data": event.get_json(),
        }
    )
    # print() lines reach the function's log; one summary line also goes to Application Insights
    # traces through the logging module.
    logging.info("cloud-health-check %s", json.dumps(result, sort_keys=True))
