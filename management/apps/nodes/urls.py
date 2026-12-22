from django.urls import path

from apps.nodes.apis import NodeApi, NodeCheckApi, NodeDetailApi, NodeRotateSecretApi

urlpatterns = [
    path("", NodeApi.as_view(), name="nodes"),
    path("<int:node_id>/", NodeDetailApi.as_view(), name="node-detail"),
    path("<int:node_id>/check/", NodeCheckApi.as_view(), name="node-check"),
    path("<int:node_id>/rotate-secret/", NodeRotateSecretApi.as_view(),
         name="node-rotate-secret"),
]
