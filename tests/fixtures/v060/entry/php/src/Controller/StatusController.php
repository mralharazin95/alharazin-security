<?php

namespace App\Controller;

class StatusController extends AbstractController
{
    #[Route('/status/summary', methods: ['GET'])]
    public function summary() { return $this->json([]); }

    #[Route('/status/details', methods: ['GET'])]
    public function details() { return $this->json([]); }
}
